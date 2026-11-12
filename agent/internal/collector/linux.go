//go:build linux

package collector

import (
	"context"
	"fmt"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"hostsec/agent/internal/record"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

func attach(path string, uid uint32) (*ebpf.Collection, []link.Link, error) {
	if runtime.GOARCH != "amd64" {
		return nil, nil, fmt.Errorf("unsupported architecture %s: the current P0 probes are x86_64 only", runtime.GOARCH)
	}
	if err := inspectKernel(); err != nil {
		return nil, nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, nil, err
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, nil, err
	}
	c, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch | ebpf.LogLevelStats, LogSizeStart: 4 << 20}})
	if err != nil {
		return nil, nil, fmt.Errorf("BPF verifier/load: %+v", err)
	}
	key := uint32(0)
	if err = c.Maps["focus_uid"].Update(&key, &uid, ebpf.UpdateAny); err != nil {
		c.Close()
		return nil, nil, err
	}
	// This unpinned map lives exactly as long as this collector process. Its
	// own TGID cannot be reused while it owns the links; do not suppress a UID,
	// executable path, or unrelated processes sharing its credentials.
	excluded, ok := c.Maps["excluded_tgid"]
	if !ok {
		c.Close()
		return nil, nil, fmt.Errorf("collector self-exclusion map missing")
	}
	self := uint32(os.Getpid())
	if err = excluded.Update(&key, &self, ebpf.UpdateAny); err != nil {
		c.Close()
		return nil, nil, fmt.Errorf("collector self-exclusion map: %w", err)
	}
	links := []link.Link{}
	for name, ps := range spec.Programs {
		p := c.Programs[name]
		var l link.Link
		switch {
		case strings.HasPrefix(ps.SectionName, "tracepoint/"):
			parts := strings.Split(ps.SectionName, "/")
			l, err = link.Tracepoint(parts[1], parts[2], p, nil)
		case strings.HasPrefix(ps.SectionName, "raw_tracepoint/"):
			l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: strings.TrimPrefix(ps.SectionName, "raw_tracepoint/"), Program: p})
		case strings.HasPrefix(ps.SectionName, "fentry/"), strings.HasPrefix(ps.SectionName, "fexit/"):
			l, err = link.AttachTracing(link.TracingOptions{Program: p})
		default:
			err = fmt.Errorf("unsupported section %s", ps.SectionName)
		}
		if err != nil {
			for _, old := range links {
				_ = old.Close()
			}
			c.Close()
			return nil, nil, fmt.Errorf("attach %s: %w", name, err)
		}
		links = append(links, l)
	}
	return c, links, nil
}
func inspectKernel() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return err
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return err
	}
	for _, name := range []string{"security_file_open", "vfs_read", "vfs_write", "tcp_v4_connect"} {
		var fn *btf.Func
		if err := spec.TypeByName(name, &fn); err != nil {
			return fmt.Errorf("BTF %s: %w", name, err)
		}
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok {
			return fmt.Errorf("BTF signature incompatible for %s", name)
		}
		if err := validatePrototype(name, proto); err != nil {
			return err
		}
		fmt.Printf("BTF %s: %+v\n", name, proto)
	}
	return nil
}
func Doctor(path string) error {
	c, links, err := attach(path, 0xffffffff)
	if err != nil {
		return err
	}
	for _, l := range links {
		defer l.Close()
	}
	defer c.Close()
	fmt.Printf("Loaded and attached %d P0 probes; behavior suites still required\n", len(links))
	return nil
}
func Run(path string, uid uint32, consume func(record.Raw) error, health ...func(map[string]uint64)) error {
	return RunContext(context.Background(), path, uid, consume, health...)
}
func RunContext(ctx context.Context, path string, uid uint32, consume func(record.Raw) error, health ...func(map[string]uint64)) error {
	return RunContextWithReady(ctx, path, uid, consume, nil, health...)
}
func RunContextWithReady(ctx context.Context, path string, uid uint32, consume func(record.Raw) error, ready func() error, health ...func(map[string]uint64)) error {
	c, links, err := attach(path, uid)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := make(chan struct{})
	var workers sync.WaitGroup
	defer func() { close(stop); workers.Wait() }()
	if len(health) > 0 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				values := map[string]uint64{}
				for index, name := range []string{"emitted", "ring_reserve_failed", "filtered", "map_update_failed", "connect_unclassified", "owner_missing", "owner_expired", "unknown_diagnostic_suppressed", "collector_self_filtered"} {
					key := uint32(index)
					var perCPU []uint64
					if c.Maps["counters"].Lookup(&key, &perCPU) == nil {
						for _, value := range perCPU {
							values[name] += value
						}
					}
				}
				health[0](values)
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Second):
				}
			}
		}()
	}
	for _, l := range links {
		defer l.Close()
	}
	reader, err := ringbuf.NewReader(c.Maps["events"])
	if err != nil {
		return err
	}
	defer reader.Close()
	if ready != nil {
		if err := ready(); err != nil {
			return fmt.Errorf("collector readiness: %w", err)
		}
	}
	return readUntilCancelled(ctx, func() ([]byte, error) {
		item, err := reader.Read()
		return item.RawSample, err
	}, reader.Close, consume)
}
