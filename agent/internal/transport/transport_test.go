package transport

import (
	"context"
	"encoding/json"
	"hostsec/agent/internal/spool"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestACKLossRetryStableIDs(t *testing.T) {
	calls := 0
	body := `{"batch_id":"b1","events":[{"event_id":"e1"}]}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte(`{"batch_id":"b1","rejected":0,"persisted_event_ids":["e1"]}`))
	}))
	defer server.Close()
	q, _ := spool.Open(t.TempDir(), 100000, time.Hour)
	_ = q.Put("b1", []byte(body))
	c, _ := New(server.URL, "test-only")
	c.HTTP = server.Client()
	items, _ := q.List()
	if c.Send(context.Background(), q, items[0]) == nil {
		t.Fatal("503 ACKed")
	}
	items, _ = q.List()
	if len(items) != 1 || string(items[0].Payload) != body {
		t.Fatal("retry mutated")
	}
	if err := c.Send(context.Background(), q, items[0]); err != nil {
		t.Fatal(err)
	}
	items, _ = q.List()
	if len(items) != 0 {
		t.Fatal("not removed after commit ACK")
	}
}
func TestCredentialsPauseAndNoPlainHTTP(t *testing.T) {
	if _, err := New("http://127.0.0.1", "x"); err == nil {
		t.Fatal("plain HTTP permitted")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer server.Close()
	q, _ := spool.Open(t.TempDir(), 10000, time.Hour)
	_ = q.Put("b1", []byte(`{"batch_id":"b1"}`))
	c, _ := New(server.URL, "x")
	c.HTTP = server.Client()
	items, _ := q.List()
	_ = c.Send(context.Background(), q, items[0])
	if !c.Paused {
		t.Fatal("blind auth retry")
	}
	items, _ = q.List()
	if len(items) != 1 {
		t.Fatal("auth lost data")
	}
}
func Test413SplitPreservesEvents(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 10000, time.Hour)
	_ = q.Put("b1", []byte(`{"batch_id":"b1","events":[{"event_id":"e1"},{"event_id":"e2"}]}`))
	items, _ := q.List()
	c := &Client{}
	if err := c.Split(q, items[0]); err != nil {
		t.Fatal(err)
	}
	items, _ = q.List()
	if len(items) != 2 {
		t.Fatal("not split")
	}
	ids := map[string]bool{}
	for _, item := range items {
		var b struct {
			Events []struct {
				ID string `json:"event_id"`
			} `json:"events"`
		}
		_ = json.Unmarshal(item.Payload, &b)
		for _, e := range b.Events {
			ids[e.ID] = true
		}
	}
	if !ids["e1"] || !ids["e2"] {
		t.Fatal("event identity changed")
	}
}
