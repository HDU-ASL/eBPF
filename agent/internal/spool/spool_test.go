package spool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCrashRecoveryAndOverflow(t *testing.T) {
	dir := t.TempDir()
	q, _ := Open(dir, 300, time.Hour)
	payload := []byte(`{"batch_id":"original","epoch":"previous"}`)
	if err := q.Put("old", payload); err != nil {
		t.Fatal(err)
	}
	if err := q.Put("old", payload); err != nil {
		t.Fatal(err)
	}
	if err := q.Put("new", []byte(`"`+strings.Repeat("x", 250)+`"`)); err == nil {
		t.Fatal("overflow accepted")
	}
	q2, _ := Open(dir, 300, time.Hour)
	items, err := q2.List()
	if err != nil || len(items) != 1 || string(items[0].Payload) != string(payload) || q2.Metrics.Overflow != 1 {
		t.Fatalf("recovery %v %+v", err, q2.Metrics)
	}
	if err = q2.Health([]byte(`{"status":"degraded"}`)); err != nil {
		t.Fatal(err)
	}
	if err = q2.Ack("old"); err != nil {
		t.Fatal(err)
	}
}
func TestCorruptAndTemporaryNotDelivered(t *testing.T) {
	q, _ := Open(t.TempDir(), 10000, time.Hour)
	_ = os.WriteFile(filepath.Join(q.Dir, "bad.json"), []byte("bad"), 0600)
	_ = os.WriteFile(filepath.Join(q.Dir, "pending.json.tmp"), []byte("partial"), 0600)
	list, _ := q.List()
	if len(list) != 0 || q.Metrics.Corrupt != 1 {
		t.Fatal("invalid delivered")
	}
}
func TestExpirationIsExplicit(t *testing.T) {
	q, _ := Open(t.TempDir(), 10000, time.Millisecond)
	_ = q.Put("old", []byte(`{}`))
	data, _ := os.ReadFile(filepath.Join(q.Dir, "old.json"))
	var e Envelope
	_ = json.Unmarshal(data, &e)
	e.Created = time.Now().Add(-time.Hour).UnixNano()
	data, _ = json.Marshal(e)
	_ = os.WriteFile(filepath.Join(q.Dir, "old.json"), data, 0600)
	list, _ := q.List()
	if len(list) != 0 || q.Metrics.Expired != 1 || len(q.Metrics.Missing) != 1 {
		t.Fatal("expiration hidden")
	}
}

func TestRetryPutCannotClaimCorruptExistingBatchIsDurable(t *testing.T) {
	for _, damage := range []string{"payload", "id", "created"} {
		t.Run(damage, func(t *testing.T) {
			q, err := Open(t.TempDir(), 10000, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte(`{"batch_id":"old","events":[{"event_id":"e1"}]}`)
			if err := q.Put("old", payload); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(q.Dir, "old.json")
			data, _ := os.ReadFile(path)
			var item Envelope
			if err := json.Unmarshal(data, &item); err != nil {
				t.Fatal(err)
			}
			switch damage {
			case "payload":
				item.Payload = json.RawMessage(`{"corrupt":true}`)
			case "id":
				item.ID = "other"
			case "created":
				item.Created = 0
			}
			data, _ = json.Marshal(item)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := q.Put("old", payload); err == nil {
				t.Fatal("corrupt prior batch reported as safely persisted")
			}
			after, _ := os.ReadFile(path)
			if string(data) != string(after) {
				t.Fatal("retry silently overwrote original evidence")
			}
			items, err := q.List()
			if err != nil || len(items) != 0 || q.Metrics.Corrupt != 1 || q.Metrics.Expired != 0 {
				t.Fatal("damaged envelope was not classified as corruption")
			}
			retained, err := os.ReadFile(filepath.Join(q.Dir, "quarantine", "old.json"))
			if err != nil || string(retained) != string(data) {
				t.Fatal("corrupt original was not retained for inspection")
			}
		})
	}
}

func TestLossConditionCountsSurviveBoundedHistoryAndRestart(t *testing.T) {
	q, _ := Open(t.TempDir(), 10000, time.Hour)
	for i := 0; i < 205; i++ {
		q.RecordLoss("agent_decode_queue_overflow")
	}
	q, _ = Open(q.Dir, 10000, time.Hour)
	data, _ := json.Marshal(q.Snapshot())
	var metrics map[string]interface{}
	_ = json.Unmarshal(data, &metrics)
	counts, ok := metrics["loss_condition_counts"].(map[string]interface{})
	if !ok || counts["agent_decode_queue_overflow"] != float64(205) {
		t.Fatal("bounded interval history erased the accumulated loss-condition count")
	}
	if len(q.Snapshot().Missing) != 100 {
		t.Fatal("cumulative counters made the detailed history unbounded")
	}
}

func TestCrashTemporaryStillConsumesTheConfiguredDiskBudget(t *testing.T) {
	q, _ := Open(t.TempDir(), 300, time.Hour)
	partial := []byte(strings.Repeat("x", 300))
	path := filepath.Join(q.Dir, "interrupted.json.tmp")
	if err := os.WriteFile(path, partial, 0600); err != nil {
		t.Fatal(err)
	}
	q, _ = Open(q.Dir, 300, time.Hour)
	if err := q.Put("new", []byte(`{}`)); err == nil {
		t.Fatal("crash leftovers were ignored when enforcing the disk limit")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(partial) {
		t.Fatal("quota handling deleted unrecovered crash evidence")
	}
	items, err := q.List()
	if err != nil || len(items) != 0 {
		t.Fatal("uncommitted crash bytes became uploadable")
	}
}

func TestConcurrentHealthSerializationAndLossRecording(t *testing.T) {
	q, _ := Open(t.TempDir(), 10000, time.Hour)
	done := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		defer close(done)
		for i := 0; i < 200; i++ {
			q.RecordLoss("agent_decode_queue_overflow")
		}
	}()
	for {
		if _, err := json.Marshal(q.Snapshot()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
			writer.Wait()
			return
		default:
		}
	}
}
