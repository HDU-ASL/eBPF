package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hostsec/agent/internal/spool"
)

func splitRequest(request *http.Request) (string, []string) {
	var batch struct {
		ID     string `json:"batch_id"`
		Events []struct {
			ID string `json:"event_id"`
		} `json:"events"`
	}
	if err := json.NewDecoder(request.Body).Decode(&batch); err != nil {
		panic(err)
	}
	ids := []string{}
	for _, event := range batch.Events {
		ids = append(ids, event.ID)
	}
	return batch.ID, ids
}
func splitACK(id string, ids []string) *http.Response {
	data, _ := json.Marshal(map[string]interface{}{"batch_id": id, "accepted": len(ids), "duplicates": 0, "rejected": 0, "persisted_event_ids": ids})
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(data)))}
}
func splitStatus(status int) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`))}
}

func TestFullSpoolCanDeliverOversizeBatchWithoutAnotherDiskCopy(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 1<<20, time.Hour)
	_ = q.Put("parent", []byte(`{"batch_id":"parent","events":[{"event_id":"e1"},{"event_id":"e2"}]}`))
	info, _ := os.Stat(filepath.Join(q.Dir, "parent.json"))
	q.Limit = info.Size()
	c, _ := New("https://host.invalid", "test-token")
	confirmed := map[string]bool{}
	c.HTTP.Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
		id, ids := splitRequest(request)
		entries, _ := os.ReadDir(q.Dir)
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".json") && entry.Name() != "parent.json" && entry.Name() != "metrics.json" {
				t.Fatal("split made another disk batch")
			}
		}
		if len(ids) > 1 {
			return splitStatus(413), nil
		}
		confirmed[ids[0]] = true
		return splitACK(id, ids), nil
	})
	items, _ := q.List()
	if err := c.Send(context.Background(), q, items[0]); err != nil {
		t.Fatalf("full spool prevented recoverable 413 delivery: %v", err)
	}
	items, _ = q.List()
	if len(items) != 0 || len(confirmed) != 2 {
		t.Fatal("parent was removed before all child ACKs")
	}
}

func TestPartialSplitRecoveryKeepsParentAgeAndStableChildIDs(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 1<<20, time.Hour)
	_ = q.Put("parent", []byte(`{"batch_id":"parent","events":[{"event_id":"e1"},{"event_id":"e2"}]}`))
	items, _ := q.List()
	original := items[0]
	idsByEvent := map[string]string{}
	failedOnce := false
	roundTrip := responseTransport(func(request *http.Request) (*http.Response, error) {
		id, ids := splitRequest(request)
		if len(ids) > 1 {
			return splitStatus(413), nil
		}
		if old, exists := idsByEvent[ids[0]]; exists && old != id {
			t.Fatal("restart regenerated a child batch identity")
		}
		idsByEvent[ids[0]] = id
		if ids[0] == "e2" && !failedOnce {
			failedOnce = true
			return splitStatus(503), nil
		}
		return splitACK(id, ids), nil
	})
	c, _ := New("https://host.invalid", "test-token")
	c.HTTP.Transport = roundTrip
	if err := c.Send(context.Background(), q, original); err == nil {
		t.Fatal("partial ACK reported whole parent success")
	}
	q, _ = spool.Open(q.Dir, 1<<20, time.Hour)
	items, _ = q.List()
	if len(items) != 1 || items[0].ID != original.ID || items[0].Created != original.Created || string(items[0].Payload) != string(original.Payload) {
		t.Fatal("partial delivery changed the durable recovery source or reset TTL")
	}
	c, _ = New("https://host.invalid", "test-token")
	c.HTTP.Transport = roundTrip
	if err := c.Send(context.Background(), q, items[0]); err != nil {
		t.Fatal(err)
	}
	items, _ = q.List()
	if len(items) != 0 || len(idsByEvent) != 2 {
		t.Fatal("restart did not finish both derived batches")
	}
}

func TestPoisonSplitChildRetainsAuditAndContinuesValidSiblings(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 1<<20, time.Hour)
	_ = q.Put("parent", []byte(`{"batch_id":"parent","events":[{"event_id":"bad"},{"event_id":"good1"},{"event_id":"good2"},{"event_id":"good3"}]}`))
	c, _ := New("https://host.invalid", "test-token")
	confirmed := map[string]bool{}
	c.HTTP.Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
		id, ids := splitRequest(request)
		if len(ids) > 1 {
			return splitStatus(413), nil
		}
		if ids[0] == "bad" {
			return splitStatus(422), nil
		}
		confirmed[ids[0]] = true
		return splitACK(id, ids), nil
	})
	items, _ := q.List()
	if err := c.Send(context.Background(), q, items[0]); err != nil {
		t.Fatal(err)
	}
	if len(confirmed) != 3 {
		t.Fatal("toxic child prevented valid siblings from being delivered")
	}
	if _, err := os.Stat(filepath.Join(q.Dir, "quarantine", "parent.json")); err != nil {
		t.Fatal("partial parent was falsely ACKed instead of quarantined")
	}
	audit, err := os.ReadFile(filepath.Join(q.Dir, "quarantine", "parent.rejection.json"))
	if err != nil {
		t.Fatal("permanent rejection has no local audit")
	}
	if !strings.Contains(string(audit), "contract_invalid") || !strings.Contains(string(audit), "good3") || !strings.Contains(string(audit), "bad") {
		t.Fatal("audit did not distinguish rejected and committed child evidence")
	}
}

func TestMaximumSplitRejectionsHaveBoundedAuditWithExactCounts(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 4<<20, time.Hour)
	events := []map[string]string{}
	for i := 0; i < 200; i++ {
		events = append(events, map[string]string{"event_id": strings.Repeat("x", 252) + fmt.Sprintf("%04d", i)})
	}
	payload, _ := json.Marshal(map[string]interface{}{"batch_id": "parent", "events": events})
	if err := q.Put("parent", payload); err != nil {
		t.Fatal(err)
	}
	c, _ := New("https://host.invalid", "test-token")
	c.HTTP.Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
		_, ids := splitRequest(request)
		if len(ids) > 1 {
			return splitStatus(413), nil
		}
		return splitStatus(422), nil
	})
	items, _ := q.List()
	if err := c.Send(context.Background(), q, items[0]); err != nil {
		t.Fatalf("bounded rejection audit prevented quarantine: %v", err)
	}
	audit, err := os.ReadFile(filepath.Join(q.Dir, "quarantine", "parent.rejection.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) > 65536 {
		t.Fatal("audit exceeds its declared bound")
	}
	var report map[string]interface{}
	_ = json.Unmarshal(audit, &report)
	if report["rejected_batch_count"] != float64(200) || report["rejected_event_count"] != float64(200) || report["details_truncated"] != true {
		t.Fatal("audit lost the total rejected count or hid detail truncation")
	}
	if _, err := os.Stat(filepath.Join(q.Dir, "quarantine", "parent.json")); err != nil {
		t.Fatal("full rejected parent was not retained")
	}
}
