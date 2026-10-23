package transport

import (
	"bytes"
	"context"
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
	HTTP           *http.Client
	BaseURL, Token string
	Paused         bool
	Retries        uint64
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
	if c.Paused {
		return errors.New("credentials paused")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/api/v1/agent/events/batch", bytes.NewReader(e.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.Retries++
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(body) > 65536 {
		return errors.New("oversize ACK")
	}
	switch resp.StatusCode {
	case 200:
		var ack struct {
			BatchID  string   `json:"batch_id"`
			IDs      []string `json:"persisted_event_ids"`
			Rejected int      `json:"rejected"`
		}
		var batch struct {
			BatchID string `json:"batch_id"`
			Events  []struct {
				ID string `json:"event_id"`
			} `json:"events"`
		}
		if json.Unmarshal(body, &ack) != nil || json.Unmarshal(e.Payload, &batch) != nil || ack.BatchID != batch.BatchID || ack.Rejected != 0 {
			return errors.New("invalid ACK")
		}
		seen := map[string]bool{}
		for _, id := range ack.IDs {
			seen[id] = true
		}
		for _, event := range batch.Events {
			if !seen[event.ID] {
				return errors.New("ACK missing persisted event")
			}
		}
		return q.Ack(e.ID)
	case 401, 403:
		c.Paused = true
		return errors.New("host credential rejected; paused")
	case 422:
		if err = q.Quarantine(e); err != nil {
			return err
		}
		return nil
	case 413:
		return c.Split(q, e)
	case 409:
		_ = q.Quarantine(e)
		return errors.New("server content conflict")
	default:
		c.Retries++
		return fmt.Errorf("retryable HTTP %d", resp.StatusCode)
	}
}
func (c *Client) Heartbeat(ctx context.Context, payload []byte) error {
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16384))
	if resp.StatusCode != 200 {
		return fmt.Errorf("heartbeat HTTP %d", resp.StatusCode)
	}
	return nil
}
func (c *Client) Split(q *spool.Queue, e spool.Envelope) error {
	var b map[string]interface{}
	if err := json.Unmarshal(e.Payload, &b); err != nil {
		return err
	}
	events, ok := b["events"].([]interface{})
	if !ok || len(events) < 2 {
		_ = q.Quarantine(e)
		return errors.New("single event exceeds body limit")
	}
	for i, part := range [][]interface{}{events[:len(events)/2], events[len(events)/2:]} {
		copy := map[string]interface{}{}
		for k, v := range b {
			copy[k] = v
		}
		copy["events"] = part
		copy["batch_id"] = uuidFrom(e.ID, byte(i))
		data, _ := json.Marshal(copy)
		if err := q.Put(copy["batch_id"].(string), data); err != nil {
			return err
		}
	}
	return q.Ack(e.ID)
}
func uuidFrom(id string, index byte) string {
	h := sha(id, index)
	h[6] = (h[6] & 15) | 64
	h[8] = (h[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}
