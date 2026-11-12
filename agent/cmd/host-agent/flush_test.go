package main

import (
	"context"
	"encoding/json"
	"errors"
	"hostsec/agent/internal/spool"
	"hostsec/agent/internal/transport"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func recoveryFixture(t *testing.T, ids ...string) *spool.Queue {
	t.Helper()
	q, err := openRecoverySpool(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		payload, _ := json.Marshal(map[string]interface{}{"batch_id": id, "events": []interface{}{map[string]string{"event_id": "fixture-" + id}}})
		if err := q.Put(id, payload); err != nil {
			t.Fatal(err)
		}
	}
	return q
}

func recoveryClient(t *testing.T, handler http.HandlerFunc) *transport.Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client, err := transport.New(server.URL, "fixture-host-token")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	return client
}

func strictRecoveryACK(w http.ResponseWriter, r *http.Request) {
	var batch struct {
		ID     string `json:"batch_id"`
		Events []struct {
			ID string `json:"event_id"`
		} `json:"events"`
	}
	_ = json.NewDecoder(r.Body).Decode(&batch)
	ids := []string{}
	for _, event := range batch.Events {
		ids = append(ids, event.ID)
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"batch_id": batch.ID, "persisted_event_ids": ids, "accepted": len(ids), "duplicates": 0, "rejected": 0})
}

func TestFlushUsesStrictTransportACKWithoutStartingCollection(t *testing.T) {
	q := recoveryFixture(t, "b1", "b2")
	client := recoveryClient(t, strictRecoveryACK)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	summary, err := flushQueue(ctx, q, client, flushWait)
	if err != nil || summary.Status != "complete" || summary.SentBatches != 2 || summary.PendingBatches != 0 || summary.Quarantined != 0 || summary.CollectionStarted {
		t.Fatalf("flush failed: %+v %v", summary, err)
	}
}

func TestFlushRejectsInvalidACKAndRetainsExactOriginalEnvelope(t *testing.T) {
	q := recoveryFixture(t, "b1")
	before, _ := os.ReadFile(filepath.Join(q.Dir, "b1.json"))
	client := recoveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"batch_id":"b1","persisted_event_ids":["wrong"],"accepted":1,"duplicates":0,"rejected":0}`))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	summary, err := flushQueue(ctx, q, client, flushWait)
	after, _ := os.ReadFile(filepath.Join(q.Dir, "b1.json"))
	if !errors.Is(err, errFlushTimeout) || summary.SentBatches != 0 || summary.PendingBatches != 1 || string(before) != string(after) {
		t.Fatalf("an invalid ACK removed or modified evidence: %+v %v", summary, err)
	}
}

func TestFlushStopsImmediatelyWhenHostCredentialIsRejected(t *testing.T) {
	q := recoveryFixture(t, "b1")
	var calls atomic.Int32
	client := recoveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	summary, err := flushQueue(context.Background(), q, client, func(context.Context, time.Duration) error {
		t.Fatal("rejected credentials were retried")
		return nil
	})
	if !errors.Is(err, transport.ErrCredentialsPaused) || calls.Load() != 1 || summary.PendingBatches != 1 {
		t.Fatalf("credentials were not paused: %+v %v", summary, err)
	}
}

func TestFlushQuarantineIsNotReportedAsConfirmedDelivery(t *testing.T) {
	q := recoveryFixture(t, "b1")
	client := recoveryClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnprocessableEntity) })
	summary, err := flushQueue(context.Background(), q, client, flushWait)
	retained, readErr := os.ReadFile(filepath.Join(q.Dir, "quarantine", "b1.json"))
	if !errors.Is(err, errFlushQuarantined) || summary.SentBatches != 0 || summary.Quarantined != 1 || summary.Status != "failed" || readErr != nil || len(retained) == 0 {
		t.Fatalf("permanent rejection was falsely confirmed: %+v %v", summary, err)
	}
}

func TestFlushRetriesTransientFailureThenAcceptsExactACK(t *testing.T) {
	q := recoveryFixture(t, "b1")
	var calls atomic.Int32
	client := recoveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		strictRecoveryACK(w, r)
	})
	summary, err := flushQueue(context.Background(), q, client, func(context.Context, time.Duration) error { return nil })
	if err != nil || calls.Load() != 2 || summary.Attempts != 2 || summary.SentBatches != 1 || summary.PendingBatches != 0 {
		t.Fatalf("transient retry failed: %+v %v", summary, err)
	}
}

func TestRecoveryModeDoesNotExpireAnOldUnconfirmedBatch(t *testing.T) {
	q := recoveryFixture(t, "old")
	path := filepath.Join(q.Dir, "old.json")
	data, _ := os.ReadFile(path)
	var envelope spool.Envelope
	_ = json.Unmarshal(data, &envelope)
	envelope.Created = time.Now().Add(-48 * time.Hour).UnixNano()
	data, _ = json.Marshal(envelope)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := openRecoverySpool(q.Dir)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := flushQueue(context.Background(), recovered, recoveryClient(t, strictRecoveryACK), flushWait)
	if err != nil || summary.SentBatches != 1 || recovered.Snapshot().Expired != 0 {
		t.Fatalf("old unconfirmed evidence was expired instead of sent: %+v %v", summary, err)
	}
}

func TestRecoveryCorruptionIsRetainedAndReportedAsFailure(t *testing.T) {
	q := recoveryFixture(t)
	broken := []byte("fixture-damaged-original-spool")
	if err := os.WriteFile(filepath.Join(q.Dir, "damaged.json"), broken, 0600); err != nil {
		t.Fatal(err)
	}
	summary, err := flushQueue(context.Background(), q, nil, flushWait)
	retained, readErr := os.ReadFile(filepath.Join(q.Dir, "quarantine", "damaged.json"))
	if !errors.Is(err, errFlushQuarantined) || summary.Quarantined != 1 || readErr != nil || string(retained) != string(broken) {
		t.Fatalf("damaged evidence was lost: %+v %v", summary, err)
	}
}

func TestFlushCannotCreateAMissingSpoolOrIgnoreCancellation(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "not-created")
	if _, err := openRecoverySpool(missing); err == nil {
		t.Fatal("flush created a new spool")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing spool was modified")
	}
	q := recoveryFixture(t, "b1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	summary, err := flushQueue(ctx, q, nil, flushWait)
	if !errors.Is(err, errFlushCancelled) || summary.PendingBatches != 1 || summary.Attempts != 0 {
		t.Fatalf("cancelled flush changed pending evidence: %+v %v", summary, err)
	}
}
