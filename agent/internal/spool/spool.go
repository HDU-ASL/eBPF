// Package spool persists immutable batches before transmission and retains oldest unacked.
package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Envelope struct {
	ID      string          `json:"id"`
	Created int64           `json:"created"`
	SHA256  string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}
type Metrics struct {
	Kernel             map[string]uint64        `json:"kernel"`
	Transport          map[string]uint64        `json:"transport,omitempty"`
	Overflow           uint64                   `json:"spool_overflow"`
	Expired            uint64                   `json:"spool_expired"`
	Corrupt            uint64                   `json:"spool_corrupt"`
	QuarantineOverflow uint64                   `json:"quarantine_overflow"`
	Missing            []map[string]interface{} `json:"missing_intervals"`
	LossConditions     map[string]uint64        `json:"loss_condition_counts,omitempty"`
	LossCountStarted   string                   `json:"loss_count_started_at,omitempty"`
}

func (q *Queue) Transport(values map[string]uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.Metrics.Transport = values
	_ = q.persist()
}

func (q *Queue) Kernel(values map[string]uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.Metrics.Kernel = values
	_ = q.persist()
}

type Queue struct {
	Dir     string
	Limit   int64
	TTL     time.Duration
	mu      sync.Mutex
	Metrics Metrics
}

func Open(dir string, limit int64, ttl time.Duration) (*Queue, error) {
	for _, p := range []string{dir, filepath.Join(dir, "quarantine"), filepath.Join(dir, "health")} {
		if err := os.MkdirAll(p, 0700); err != nil {
			return nil, err
		}
	}
	q := &Queue{Dir: dir, Limit: limit, TTL: ttl, Metrics: Metrics{Missing: []map[string]interface{}{}}}
	if data, err := os.ReadFile(filepath.Join(dir, "metrics.json")); err == nil {
		_ = json.Unmarshal(data, &q.Metrics)
	}
	return q, nil
}
func sum(payload []byte) string { v := sha256.Sum256(payload); return hex.EncodeToString(v[:]) }
func validEnvelope(e Envelope, id string) bool {
	return id != "" && !strings.ContainsAny(id, "/\\.") && e.ID == id && e.Created > 0 && e.SHA256 == sum(e.Payload)
}
func atomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
func (q *Queue) persist() error {
	data, _ := json.Marshal(q.Metrics)
	return atomic(filepath.Join(q.Dir, "metrics.json"), data)
}
func (q *Queue) loss(kind string) {
	if q.Metrics.LossConditions == nil {
		q.Metrics.LossConditions = map[string]uint64{}
		q.Metrics.LossCountStarted = time.Now().UTC().Format(time.RFC3339Nano)
	}
	q.Metrics.LossConditions[kind]++
	q.Metrics.Missing = append(q.Metrics.Missing, map[string]interface{}{"observed_at_unix_ns": time.Now().UnixNano(), "reason": kind})
	if len(q.Metrics.Missing) > 100 {
		q.Metrics.Missing = q.Metrics.Missing[len(q.Metrics.Missing)-100:]
	}
	_ = q.persist()
}
func (q *Queue) usage(dir string) int64 {
	var total int64
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if (strings.HasSuffix(entry.Name(), ".json") || strings.HasSuffix(entry.Name(), ".json.tmp")) && entry.Name() != "metrics.json" && entry.Name() != "metrics.json.tmp" {
			info, err := entry.Info()
			if err == nil {
				total += info.Size()
			}
		}
	}
	return total
}
func (q *Queue) Put(id string, payload []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if id == "" || strings.ContainsAny(id, "/\\.") {
		return errors.New("invalid batch id")
	}
	path := filepath.Join(q.Dir, id+".json")
	if old, err := os.ReadFile(path); err == nil {
		var e Envelope
		if json.Unmarshal(old, &e) != nil || !validEnvelope(e, id) {
			return errors.New("existing spool batch is corrupt")
		}
		if e.SHA256 == sum(payload) {
			return nil
		}
		return errors.New("batch content conflict")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	e := Envelope{ID: id, Created: time.Now().UnixNano(), SHA256: sum(payload), Payload: payload}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if q.usage(q.Dir)+int64(len(data)) > q.Limit {
		q.Metrics.Overflow++
		q.loss("spool_full_rejected_new")
		return errors.New("spool full")
	}
	return atomic(path, data)
}
func (q *Queue) List() ([]Envelope, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entries, err := os.ReadDir(q.Dir)
	if err != nil {
		return nil, err
	}
	result := []Envelope{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") || entry.Name() == "metrics.json" {
			continue
		}
		path := filepath.Join(q.Dir, entry.Name())
		data, err := os.ReadFile(path)
		var e Envelope
		if err != nil || json.Unmarshal(data, &e) != nil || !validEnvelope(e, strings.TrimSuffix(entry.Name(), ".json")) {
			q.Metrics.Corrupt++
			q.loss("spool_digest_failure")
			if q.usage(filepath.Join(q.Dir, "quarantine"))+int64(len(data)) > q.Limit/8 {
				q.Metrics.QuarantineOverflow++
				q.loss("quarantine_full")
				_ = os.Remove(path)
			} else {
				_ = os.Rename(path, filepath.Join(q.Dir, "quarantine", entry.Name()))
			}
			continue
		}
		if time.Since(time.Unix(0, e.Created)) > q.TTL {
			q.Metrics.Expired++
			q.loss("spool_ttl_expired")
			_ = os.Remove(path)
			continue
		}
		result = append(result, e)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Created < result[j].Created })
	return result, nil
}
func (q *Queue) Ack(id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if strings.ContainsAny(id, "/\\.") {
		return errors.New("invalid id")
	}
	return os.Remove(filepath.Join(q.Dir, id+".json"))
}
func (q *Queue) Quarantine(e Envelope) error {
	return q.QuarantineReport(e, nil)
}

// Rejection metadata contains status codes and evidence IDs, never an
// untrusted HTTP error body. It shares the bounded quarantine capacity.
func (q *Queue) QuarantineReport(e Envelope, report []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !validEnvelope(e, e.ID) {
		return errors.New("invalid quarantine envelope")
	}
	if len(report) > 65536 || (len(report) > 0 && !json.Valid(report)) {
		return errors.New("invalid quarantine report")
	}
	dir := filepath.Join(q.Dir, "quarantine")
	data, _ := json.Marshal(e)
	reportPath := filepath.Join(dir, e.ID+".rejection.json")
	var oldReportSize int64
	if stat, err := os.Stat(reportPath); err == nil {
		oldReportSize = stat.Size()
	}
	if q.usage(dir)-oldReportSize+int64(len(data)+len(report)) > q.Limit/8 {
		q.Metrics.QuarantineOverflow++
		q.loss("quarantine_full")
		_ = os.Remove(filepath.Join(q.Dir, e.ID+".json"))
		return errors.New("quarantine full")
	}
	if len(report) > 0 {
		if err := atomic(reportPath, report); err != nil {
			return err
		}
	}
	return os.Rename(filepath.Join(q.Dir, e.ID+".json"), filepath.Join(dir, e.ID+".json"))
}
func (q *Queue) Health(payload []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(payload) > 16384 {
		return errors.New("health too large")
	}
	return atomic(filepath.Join(q.Dir, "health", "latest.json"), payload)
}
func (q *Queue) Snapshot() Metrics {
	q.mu.Lock()
	defer q.mu.Unlock()
	m := q.Metrics
	m.Missing = append([]map[string]interface{}{}, m.Missing...)
	if m.LossConditions != nil {
		m.LossConditions = make(map[string]uint64, len(q.Metrics.LossConditions))
		for kind, count := range q.Metrics.LossConditions {
			m.LossConditions[kind] = count
		}
	}
	return m
}
func (q *Queue) RecordLoss(kind string) { q.mu.Lock(); defer q.mu.Unlock(); q.loss(kind) }
