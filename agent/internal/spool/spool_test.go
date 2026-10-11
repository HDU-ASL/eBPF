package spool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
