package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hostsec/agent/internal/collector"
	"hostsec/agent/internal/normalize"
	"hostsec/agent/internal/record"
	"hostsec/agent/internal/spool"
	"hostsec/agent/internal/transport"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0"

func uuid() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: host-agent version|doctor|run|flush --config FILE")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ExitOnError)
		path := fs.String("object", "sensor_bpfel.o", "BPF object")
		_ = fs.Bool("load", false, "load and attach required probes")
		_ = fs.Parse(os.Args[2:])
		if err := collector.Doctor(*path); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
	case "run":
		if err := run(); err != nil {
			fatal(err)
		}
	case "flush":
		if err := flushCommand(); err != nil {
			fatal(err)
		}
	case "selftest":
		if runtime.GOOS != "linux" {
			fmt.Fprintln(os.Stderr, "BLOCKED_KERNEL: selftest requires Linux")
			os.Exit(3)
		}
		fs := flag.NewFlagSet("selftest", flag.ExitOnError)
		suite := fs.String("suite", "process", "process|file|tcp")
		repo := fs.String("repo", ".", "project checkout containing helpers")
		config := fs.String("config", "/etc/host-agent/config.json", "protected config")
		_ = fs.Parse(os.Args[2:])
		if *suite != "process" && *suite != "file" && *suite != "tcp" {
			os.Exit(2)
		}
		python := filepath.Join(*repo, ".venv/bin/python")
		if _, err := os.Stat(python); err != nil {
			python = "python3"
		}
		command := exec.Command(python, filepath.Join(*repo, "scripts/live.py"), "live-"+*suite)
		command.Dir = *repo
		command.Env = append(os.Environ(), "AGENT_CONFIG="+*config)
		command.Stdout = os.Stdout
		command.Stderr = os.Stderr
		if err := command.Run(); err != nil {
			if code, ok := err.(*exec.ExitError); ok {
				os.Exit(code.ExitCode())
			}
			fatal(err)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(2)
	}
}
func run() error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", "/etc/host-agent/config.json", "protected configuration")
	output := fs.String("jsonl", "", "optional local live JSONL evidence")
	readyPath := fs.String("ready-file", "", "exclusive readiness marker after probes attach and ring reader opens")
	_ = fs.Parse(os.Args[2:])
	data, err := os.ReadFile(*configPath)
	if err != nil {
		return err
	}
	cfg, err := normalize.LoadConfig(data)
	if err != nil {
		return err
	}
	token, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return err
	}
	c, err := transport.New(cfg.APIURL, strings.TrimSpace(string(token)))
	if err != nil {
		return err
	}
	q, err := spool.Open(cfg.SpoolDir, 256<<20, 24*time.Hour)
	if err != nil {
		return err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fmt.Errorf("BLOCKED_KERNEL: %w", err)
	}
	n := normalize.New(cfg.HostID, strings.TrimSpace(string(boot)), uuid())
	n.Profiles = cfg.ServiceProfiles
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var log *os.File
	if *output != "" {
		log, err = os.OpenFile(*output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer log.Close()
	}
	events := make(chan json.RawMessage, 512)
	collected := make(chan error, 1)
	go func() {
		defer close(events)
		err := collector.RunContextWithReady(ctx, cfg.BPFObject, cfg.FocusUID, func(r record.Raw) error {
			event, err := n.Event(r)
			if err != nil {
				q.RecordLoss("normalization_error")
				return err
			}
			if log != nil {
				if _, err := log.Write(append(event, '\n')); err != nil {
					q.RecordLoss("local_evidence_write_failed")
					return err
				}
			}
			select {
			case events <- event:
				return nil
			default:
				q.RecordLoss("agent_decode_queue_overflow")
				return nil
			}
		}, func() error { return writeReady(*readyPath, n.Host, n.Epoch) }, q.Kernel)
		if errors.Is(err, context.Canceled) {
			// Already decoded events are drained below. The remaining kernel
			// buffer was not acknowledged and its unknown extent stays explicit.
			q.RecordLoss("collector_cancelled_kernel_buffer_unread")
		} else if err != nil {
			q.RecordLoss("collector_failed")
		}
		collected <- err
		cancel()
	}()
	go func() {
		backoff := time.Second
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			items, _ := q.List()
			failed := false
			for _, item := range items {
				if c.Send(ctx, q, item) != nil {
					failed = true
					break
				}
			}
			if failed {
				if backoff < 30*time.Second {
					backoff *= 2
					if backoff > 30*time.Second {
						backoff = 30 * time.Second
					}
				}
			} else {
				backoff = time.Second
			}
		}
	}()
	go func() {
		for {
			q.Transport(c.Metrics())
			m := q.Snapshot()
			body, err := heartbeatPayload(m)
			if err == nil {
				_ = q.Health(body)
				_ = c.Heartbeat(ctx, body)
			} else {
				fmt.Fprintln(os.Stderr, "health encoding failed:", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}()
	// Cancellation stops the ring reader; drain all already decoded events until
	// the collector closes the channel, then persist the final batch before exit.
	persistErr := persistBatches(events, n.Epoch, q, 100*time.Millisecond)
	collectorErr := <-collected
	if errors.Is(collectorErr, context.Canceled) {
		collectorErr = nil
	}
	return errors.Join(persistErr, collectorErr)
}

func persistBatches(events <-chan json.RawMessage, epoch string, q *spool.Queue, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	pending := []json.RawMessage{}
	pendingBytes := 0
	var firstErr error
	flush := func() {
		if len(pending) == 0 {
			return
		}
		id := uuid()
		batch := map[string]interface{}{"batch_id": id, "schema_version": 1, "agent_epoch": epoch, "events": pending}
		data, _ := json.Marshal(batch)
		if err := q.Put(id, data); err != nil {
			q.RecordLoss("spool_persistence_failed")
			fmt.Fprintln(os.Stderr, "spool persistence failed:", err)
			if firstErr == nil {
				firstErr = err
			}
		}
		pending = nil
		pendingBytes = 0
	}
	for {
		select {
		case event, ok := <-events:
			if !ok {
				flush()
				return firstErr
			}
			if pendingBytes+len(event) > 480*1024 {
				flush()
			}
			pending = append(pending, event)
			pendingBytes += len(event)
			if len(pending) >= 100 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
