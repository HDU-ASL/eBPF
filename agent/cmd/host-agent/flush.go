package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hostsec/agent/internal/normalize"
	"hostsec/agent/internal/spool"
	"hostsec/agent/internal/transport"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var (
	errFlushTimeout     = errors.New("flush_deadline_exceeded")
	errFlushCancelled   = errors.New("flush_cancelled")
	errFlushQuarantined = errors.New("flush_unconfirmed_quarantine_retained")
)

type flushSender interface {
	Send(context.Context, *spool.Queue, spool.Envelope) error
}

type flushSummary struct {
	Status            string `json:"status"`
	SentBatches       int    `json:"sent_batches"`
	Attempts          int    `json:"attempts"`
	PendingBatches    int    `json:"pending_spool_batches"`
	Quarantined       int    `json:"quarantined_batches"`
	CollectionStarted bool   `json:"collection_started"`
}

func spoolFileCounts(dir string) (pending, quarantined int, err error) {
	count := func(folder string, quarantine bool) (int, error) {
		entries, err := os.ReadDir(folder)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") && entry.Name() != "metrics.json" && (!quarantine || !strings.HasSuffix(entry.Name(), ".rejection.json")) {
				n++
			}
		}
		return n, nil
	}
	pending, err = count(dir, false)
	if err != nil {
		return
	}
	quarantined, err = count(filepath.Join(dir, "quarantine"), true)
	return
}

func flushContextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errFlushTimeout
	}
	return errFlushCancelled
}

func flushWait(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return flushContextError(ctx)
	}
}

func openRecoverySpool(dir string) (*spool.Queue, error) {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("flush_existing_spool_required")
	}
	// There are no new Put calls in recovery mode. Keep every unconfirmed
	// source, including old/corrupt batches, instead of applying run-time TTL
	// or quarantine eviction while the operator is trying to recover it.
	return spool.Open(dir, int64(1<<63-1), time.Duration(1<<63-1))
}

// The caller must stop collection before taking exclusive ownership of this
// spool. Delivery remains entirely in transport.Send: only its exact ACK can
// remove a parent; permanent rejections preserve that parent in quarantine.
func flushQueue(ctx context.Context, q *spool.Queue, sender flushSender, wait func(context.Context, time.Duration) error) (summary flushSummary, err error) {
	summary.Status = "failed"
	defer func() {
		pending, quarantined, countErr := spoolFileCounts(q.Dir)
		summary.PendingBatches, summary.Quarantined = pending, quarantined
		if countErr != nil && err == nil {
			err = errors.New("flush_spool_inventory_failed")
		}
		if err == nil && (pending != 0 || quarantined != 0) {
			err = errFlushQuarantined
		}
		if err == nil {
			summary.Status = "complete"
		}
	}()
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return summary, flushContextError(ctx)
		}
		before := q.Snapshot()
		items, listErr := q.List()
		if listErr != nil {
			return summary, errors.New("flush_spool_inventory_failed")
		}
		if q.Snapshot().Corrupt != before.Corrupt {
			return summary, errFlushQuarantined
		}
		if len(items) == 0 {
			return summary, nil
		}
		retry := false
		for _, item := range items {
			if ctx.Err() != nil {
				return summary, flushContextError(ctx)
			}
			summary.Attempts++
			sendErr := sender.Send(ctx, q, item)
			if sendErr != nil {
				if errors.Is(sendErr, transport.ErrCredentialsPaused) {
					return summary, transport.ErrCredentialsPaused
				}
				if ctx.Err() != nil {
					return summary, flushContextError(ctx)
				}
				retry = true
				break
			}
			if _, statErr := os.Stat(filepath.Join(q.Dir, "quarantine", item.ID+".json")); statErr == nil {
				return summary, errFlushQuarantined
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return summary, errors.New("flush_spool_inventory_failed")
			}
			summary.SentBatches++
			backoff = time.Second
		}
		if retry {
			if waitErr := wait(ctx, backoff); waitErr != nil {
				return summary, waitErr
			}
			if backoff < 5*time.Second {
				backoff *= 2
				if backoff > 5*time.Second {
					backoff = 5 * time.Second
				}
			}
		}
	}
}

func flushCommand() error {
	fs := flag.NewFlagSet("flush", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/host-agent/config.json", "protected configuration; stop the collector before flushing its spool")
	timeout := fs.Duration("timeout", 90*time.Second, "total flush deadline, greater than zero and at most 10m")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return errors.New("flush_parameters_invalid")
	}
	if fs.NArg() != 0 || *timeout <= 0 || *timeout > 10*time.Minute {
		return errors.New("flush_parameters_invalid")
	}
	data, err := os.ReadFile(*configPath)
	if err != nil {
		return errors.New("flush_configuration_unavailable")
	}
	cfg, err := normalize.LoadConfig(data)
	if err != nil {
		return errors.New("flush_configuration_invalid")
	}
	token, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return errors.New("flush_credential_unavailable")
	}
	client, err := transport.New(cfg.APIURL, strings.TrimSpace(string(token)))
	if err != nil {
		return errors.New("flush_transport_configuration_invalid")
	}
	q, err := openRecoverySpool(cfg.SpoolDir)
	if err != nil {
		return errors.New("flush_spool_unavailable")
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, *timeout)
	defer cancel()
	summary, flushErr := flushQueue(ctx, q, client, flushWait)
	if err := json.NewEncoder(os.Stdout).Encode(summary); err != nil {
		return errors.New("flush_summary_write_failed")
	}
	if flushErr != nil {
		return fmt.Errorf("flush incomplete: %w", flushErr)
	}
	return nil
}
