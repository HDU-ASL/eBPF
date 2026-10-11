package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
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
		fmt.Fprintln(os.Stderr, "usage: host-agent version|doctor|run --config FILE")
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
		run()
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
func run() {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", "/etc/host-agent/config.json", "protected configuration")
	output := fs.String("jsonl", "", "optional local live JSONL evidence")
	_ = fs.Parse(os.Args[2:])
	data, err := os.ReadFile(*configPath)
	if err != nil {
		fatal(err)
	}
	var cfg normalize.Config
	if err = json.Unmarshal(data, &cfg); err != nil {
		fatal(err)
	}
	token, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		fatal(err)
	}
	c, err := transport.New(cfg.APIURL, strings.TrimSpace(string(token)))
	if err != nil {
		fatal(err)
	}
	q, err := spool.Open(cfg.SpoolDir, 256<<20, 24*time.Hour)
	if err != nil {
		fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		fatal(fmt.Errorf("BLOCKED_KERNEL: %w", err))
	}
	n := normalize.New(cfg.HostID, strings.TrimSpace(string(boot)), uuid())
	n.Profiles = cfg.ServiceProfiles
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var log *os.File
	if *output != "" {
		log, err = os.OpenFile(*output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			fatal(err)
		}
		defer log.Close()
	}
	events := make(chan json.RawMessage, 512)
	go func() {
		err := collector.Run(cfg.BPFObject, cfg.FocusUID, func(r record.Raw) error {
			event, err := n.Event(r)
			if err != nil {
				return err
			}
			if log != nil {
				_, _ = log.Write(append(event, '\n'))
			}
			select {
			case events <- event:
				return nil
			default:
				q.RecordLoss("agent_decode_queue_overflow")
				return nil
			}
		}, q.Kernel)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			cancel()
		}
		close(events)
	}()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	pending := []json.RawMessage{}
	pendingBytes := 0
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
				}
			} else {
				backoff = time.Second
			}
		}
	}()
	go func() {
		for {
			m := q.Snapshot()
			body, _ := json.Marshal(map[string]interface{}{"mode": "live", "agent_version": version, "capabilities": []string{"process", "sync-vfs", "active-ipv4-tcp", "lifecycle-unconfirmed"}, "counters": m, "missing_intervals": m.Missing})
			_ = q.Health(body)
			_ = c.Heartbeat(ctx, body)
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
		}
	}()
	flush := func() {
		if len(pending) == 0 {
			return
		}
		id := uuid()
		batch := map[string]interface{}{"batch_id": id, "schema_version": 1, "agent_epoch": n.Epoch, "events": pending}
		data, _ := json.Marshal(batch)
		if err := q.Put(id, data); err != nil {
			fmt.Fprintln(os.Stderr, "spool persistence failed:", err)
		}
		pending = nil
		pendingBytes = 0
	}
	for {
		select {
		case event, ok := <-events:
			if !ok {
				flush()
				return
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
		case <-ctx.Done():
			flush()
			return
		}
	}
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
