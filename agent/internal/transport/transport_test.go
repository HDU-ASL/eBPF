package transport

import (
	"context"
	"encoding/json"
	"errors"
	"hostsec/agent/internal/spool"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
		_, _ = w.Write([]byte(`{"batch_id":"b1","accepted":1,"duplicates":0,"rejected":0,"persisted_event_ids":["e1"]}`))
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

type responseTransport func(*http.Request) (*http.Response, error)

func (f responseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type unreadableBody struct{}

func (unreadableBody) Read([]byte) (int, error) { return 0, errors.New("response body read failed") }
func (unreadableBody) Close() error             { return nil }

func TestErrorResponseBodyCannotBypassStatusHandling(t *testing.T) {
	for _, status := range []int{401, 403, 413, 422} {
		for _, broken := range []bool{false, true} {
			t.Run(http.StatusText(status)+map[bool]string{true: "-read-error", false: "-large-body"}[broken], func(t *testing.T) {
				q, err := spool.Open(t.TempDir(), 10000, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				if err := q.Put("b1", []byte(`{"batch_id":"b1","events":[{"event_id":"e1"},{"event_id":"e2"}]}`)); err != nil {
					t.Fatal(err)
				}
				c, err := New("https://host.invalid", "test-host-token")
				if err != nil {
					t.Fatal(err)
				}
				c.HTTP.Transport = responseTransport(func(*http.Request) (*http.Response, error) {
					var body io.ReadCloser = io.NopCloser(strings.NewReader(strings.Repeat("x", 65537)))
					if broken {
						body = unreadableBody{}
					}
					return &http.Response{StatusCode: status, Header: http.Header{}, Body: body}, nil
				})
				items, _ := q.List()
				err = c.Send(context.Background(), q, items[0])
				items, _ = q.List()
				switch status {
				case 401, 403:
					if err == nil || !c.Paused || len(items) != 1 {
						t.Fatal("credential failure did not pause while preserving evidence")
					}
				case 413:
					if err != nil || len(items) != 2 {
						t.Fatalf("413 did not split by event boundary: %v", err)
					}
				case 422:
					_, retained := os.Stat(filepath.Join(q.Dir, "quarantine", "b1.json"))
					if err != nil || len(items) != 0 || retained != nil {
						t.Fatal("422 did not retain poison batch in quarantine")
					}
				}
			})
		}
	}
}

func TestMalformedACKNeverDeletesPersistedBatch(t *testing.T) {
	for _, ack := range []string{
		`{"batch_id":"b1","accepted":1,"duplicates":0,"persisted_event_ids":["e1"]}`,
		`{"batch_id":"b1","accepted":1,"duplicates":0,"rejected":null,"persisted_event_ids":["e1"]}`,
		`{"batch_id":"b1","duplicates":0,"rejected":0,"persisted_event_ids":["e1"]}`,
		`{"batch_id":"b1","accepted":1,"rejected":0,"persisted_event_ids":["e1"]}`,
		`{"batch_id":"b1","accepted":0,"duplicates":0,"rejected":0,"persisted_event_ids":["e1"]}`,
		`{"batch_id":"b1","accepted":1,"duplicates":0,"rejected":0,"persisted_event_ids":["e1","extra"]}`,
	} {
		q, _ := spool.Open(t.TempDir(), 10000, time.Hour)
		_ = q.Put("b1", []byte(`{"batch_id":"b1","events":[{"event_id":"e1"}]}`))
		c, _ := New("https://host.invalid", "test-host-token")
		c.HTTP.Transport = responseTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(ack))}, nil
		})
		items, _ := q.List()
		if err := c.Send(context.Background(), q, items[0]); err == nil {
			t.Fatalf("invalid ACK accepted: %s", ack)
		}
		items, _ = q.List()
		if len(items) != 1 {
			t.Fatal("invalid ACK removed unconfirmed evidence")
		}
	}
}

func TestCommittedDuplicateACKStillConfirmsDelivery(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 10000, time.Hour)
	_ = q.Put("b1", []byte(`{"batch_id":"b1","events":[{"event_id":"e1"}]}`))
	c, _ := New("https://host.invalid", "test-host-token")
	c.HTTP.Transport = responseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"batch_id":"b1","accepted":0,"duplicates":1,"rejected":0,"persisted_event_ids":["e1"]}`))}, nil
	})
	items, _ := q.List()
	if err := c.Send(context.Background(), q, items[0]); err != nil {
		t.Fatal(err)
	}
	items, _ = q.List()
	if len(items) != 0 {
		t.Fatal("fully committed duplicate remained unacknowledged")
	}
}

func TestACKCannotRepeatOneIDInsteadOfAnother(t *testing.T) {
	q, _ := spool.Open(t.TempDir(), 10000, time.Hour)
	_ = q.Put("b1", []byte(`{"batch_id":"b1","events":[{"event_id":"e1"},{"event_id":"e2"}]}`))
	c, _ := New("https://host.invalid", "test-host-token")
	c.HTTP.Transport = responseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"batch_id":"b1","accepted":2,"duplicates":0,"rejected":0,"persisted_event_ids":["e1","e1"]}`))}, nil
	})
	items, _ := q.List()
	if err := c.Send(context.Background(), q, items[0]); err == nil {
		t.Fatal("repeated ACK ID hid a missing event")
	}
	items, _ = q.List()
	if len(items) != 1 {
		t.Fatal("incomplete ACK deleted evidence")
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

func TestRejectAmbiguousEndpointAndEmptyCredentials(t *testing.T) {
	for _, endpoint := range []string{
		"https://user:secret@host.invalid", "https://host.invalid/?key=secret",
		"https://host.invalid/?", "https://host.invalid/#other", "https://host.invalid/#", "https://host.invalid/prefix",
	} {
		if _, err := New(endpoint, "host-test-token"); err == nil {
			t.Fatalf("accepted ambiguous credential endpoint %q", endpoint)
		}
	}
	if _, err := New("https://host.invalid", " \n "); err == nil {
		t.Fatal("empty credential accepted")
	}
	c, err := New("https://host.invalid/", "host-test-token")
	if err != nil || c.BaseURL != "https://host.invalid" {
		t.Fatal("root slash not normalized")
	}
}

func TestRedirectCannotForwardHostCredential(t *testing.T) {
	redirected := false
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(200)
	}))
	defer destination.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	c, err := New(origin.URL, "host-test-token")
	if err != nil {
		t.Fatal(err)
	}
	// Keep the production redirect policy while trusting the test TLS server.
	c.HTTP.Transport = origin.Client().Transport
	q, _ := spool.Open(t.TempDir(), 10000, time.Hour)
	_ = q.Put("b1", []byte(`{"batch_id":"b1","events":[{"event_id":"e1"}]}`))
	items, _ := q.List()
	if err := c.Send(context.Background(), q, items[0]); err == nil {
		t.Fatal("deployment redirect was treated as an ACK")
	}
	items, _ = q.List()
	if redirected || len(items) != 1 {
		t.Fatal("redirect received credentials or removed unacked evidence")
	}
}
