package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hostsec/agent/internal/spool"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Client struct {
	mu             sync.Mutex
	stateMu        sync.Mutex
	HTTP           *http.Client
	BaseURL, Token string
	Paused         bool
	Retries        uint64
}

var ErrCredentialsPaused = errors.New("host credential rejected; paused")

func (c *Client) isPaused() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.Paused
}
func (c *Client) pause() {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.Paused = true
}
func (c *Client) retry() {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.Retries++
}
func (c *Client) Metrics() map[string]uint64 {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	paused := uint64(0)
	if c.Paused {
		paused = 1
	}
	return map[string]uint64{"credential_paused": paused, "retries": c.Retries}
}

func New(base, token string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(base, "#") || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, errors.New("HTTPS origin without credentials, path, query or fragment required")
	}
	if strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("nonempty host credential required")
	}
	return &Client{HTTP: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		// Host credentials are scoped to the configured origin. A deployment
		// redirect must be fixed in configuration rather than forwarded a token.
		return http.ErrUseLastResponse
	}}, BaseURL: strings.TrimSuffix(base, "/"), Token: token}, nil
}
func (c *Client) Send(ctx context.Context, q *spool.Queue, e spool.Envelope) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	result, err := c.deliver(ctx, e)
	if err != nil {
		return err
	}
	if len(result.Rejected) > 0 {
		audit, err := rejectionAudit(result)
		if err != nil {
			return err
		}
		return q.QuarantineReport(e, audit)
	}
	return q.Ack(e.ID)
}

type rejectedBatch struct {
	BatchID    string   `json:"batch_id"`
	Code       string   `json:"error_code"`
	HTTPStatus int      `json:"http_status"`
	EventIDs   []string `json:"event_ids"`
}
type delivery struct {
	Confirmed []string        `json:"confirmed_event_ids"`
	Rejected  []rejectedBatch `json:"rejected_batches"`
}

// The original immutable spool batch remains the recovery source throughout
// every derived request. Stable child IDs make a restart after a partial ACK
// idempotent without allocating another copy or extending the parent's TTL.
func (c *Client) deliver(ctx context.Context, e spool.Envelope) (delivery, error) {
	var result delivery
	if c.isPaused() {
		return result, ErrCredentialsPaused
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/api/v1/agent/events/batch", bytes.NewReader(e.Payload))
	if err != nil {
		return result, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.retry()
		return result, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		if err != nil || len(body) > 65536 {
			return result, errors.New("invalid or oversize ACK body")
		}
		var ack struct {
			BatchID    string   `json:"batch_id"`
			IDs        []string `json:"persisted_event_ids"`
			Accepted   *int     `json:"accepted"`
			Duplicates *int     `json:"duplicates"`
			Rejected   *int     `json:"rejected"`
		}
		var batch struct {
			BatchID string `json:"batch_id"`
			Events  []struct {
				ID string `json:"event_id"`
			} `json:"events"`
		}
		if json.Unmarshal(body, &ack) != nil || json.Unmarshal(e.Payload, &batch) != nil || batch.BatchID != e.ID || ack.BatchID != batch.BatchID ||
			ack.Accepted == nil || ack.Duplicates == nil || ack.Rejected == nil || *ack.Accepted < 0 || *ack.Duplicates < 0 || *ack.Rejected != 0 ||
			len(batch.Events) == 0 || *ack.Accepted+*ack.Duplicates != len(batch.Events) || len(ack.IDs) != len(batch.Events) {
			return result, errors.New("invalid ACK")
		}
		expected := map[string]int{}
		for _, event := range batch.Events {
			if event.ID == "" {
				return result, errors.New("invalid batch event ID")
			}
			expected[event.ID]++
		}
		for _, id := range ack.IDs {
			if expected[id] == 0 {
				return result, errors.New("ACK persisted event IDs differ from batch")
			}
			expected[id]--
		}
		result.Confirmed = ack.IDs
		return result, nil
	case 401, 403:
		c.pause()
		return result, ErrCredentialsPaused
	case 413:
		_ = resp.Body.Close()
		children, err := splitEnvelope(e)
		if err != nil {
			return result, err
		}
		if len(children) > 0 {
			for _, child := range children {
				part, err := c.deliver(ctx, child)
				if err != nil {
					return result, err
				}
				result.Confirmed = append(result.Confirmed, part.Confirmed...)
				result.Rejected = append(result.Rejected, part.Rejected...)
			}
			return result, nil
		}
		fallthrough
	case 422, 409:
		code := map[int]string{413: "event_exceeds_body_limit", 422: "contract_invalid", 409: "content_conflict"}[resp.StatusCode]
		var batch struct {
			Events []struct {
				ID string `json:"event_id"`
			} `json:"events"`
		}
		if err := json.Unmarshal(e.Payload, &batch); err != nil {
			return result, err
		}
		ids := []string{}
		for _, event := range batch.Events {
			ids = append(ids, event.ID)
		}
		result.Rejected = []rejectedBatch{{BatchID: e.ID, Code: code, HTTPStatus: resp.StatusCode, EventIDs: ids}}
		return result, nil
	default:
		c.retry()
		return result, fmt.Errorf("retryable HTTP %d", resp.StatusCode)
	}
}
func (c *Client) Heartbeat(ctx context.Context, payload []byte) error {
	if c.isPaused() {
		return ErrCredentialsPaused
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/api/v1/agent/heartbeat", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		c.pause()
		return ErrCredentialsPaused
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16384))
	if resp.StatusCode != 200 {
		return fmt.Errorf("heartbeat HTTP %d", resp.StatusCode)
	}
	return nil
}
func splitEnvelope(e spool.Envelope) ([]spool.Envelope, error) {
	var b map[string]json.RawMessage
	if err := json.Unmarshal(e.Payload, &b); err != nil {
		return nil, err
	}
	var events []json.RawMessage
	if err := json.Unmarshal(b["events"], &events); err != nil {
		return nil, err
	}
	if len(events) > 200 {
		return nil, errors.New("batch exceeds local split event bound")
	}
	if len(events) < 2 {
		return nil, nil
	}
	children := []spool.Envelope{}
	for i, part := range [][]json.RawMessage{events[:len(events)/2], events[len(events)/2:]} {
		copy := map[string]json.RawMessage{}
		for k, v := range b {
			copy[k] = v
		}
		copy["events"], _ = json.Marshal(part)
		id := uuidFrom(e.ID, byte(i))
		copy["batch_id"], _ = json.Marshal(id)
		data, err := json.Marshal(copy)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(data)
		children = append(children, spool.Envelope{ID: id, Created: e.Created, SHA256: fmt.Sprintf("%x", digest), Payload: data})
	}
	return children, nil
}
func uuidFrom(id string, index byte) string {
	h := sha(id, index)
	h[6] = (h[6] & 15) | 64
	h[8] = (h[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}
