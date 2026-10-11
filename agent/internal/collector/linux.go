//go:build linux

package collector

import (
	"fmt"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"hostsec/agent/internal/record"
	"os"
	"strings"
	"time"
)

func attach(path string, uid uint32) (*ebpf.Collection, []link.Link, error) {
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
func Doctor(path string) error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return err
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return err
	}
	for name, count := range map[string]int{"security_file_open": 1, "vfs_read": 4, "vfs_write": 4, "tcp_v4_connect": 3} {
		var fn *btf.Func
		if err := spec.TypeByName(name, &fn); err != nil {
			return fmt.Errorf("BTF %s: %w", name, err)
		}
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok || len(proto.Params) != count {
			return fmt.Errorf("BTF signature incompatible for %s", name)
		}
		pointer, ok := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
		if !ok {
			return fmt.Errorf("BTF first parameter is not a pointer: %s", name)
		}
		structure, ok := btf.UnderlyingType(pointer.Target).(*btf.Struct)
		expected := "file"
		if name == "tcp_v4_connect" {
			expected = "sock"
		}
		if !ok || structure.Name != expected {
			return fmt.Errorf("BTF first parameter type incompatible for %s", name)
		}
		if name == "vfs_read" || name == "vfs_write" {
			ret, ok := btf.UnderlyingType(proto.Return).(*btf.Int)
			if !ok || ret.Size != 8 {
				return fmt.Errorf("BTF ssize_t return incompatible for %s", name)
			}
			if _, ok := btf.UnderlyingType(proto.Params[3].Type).(*btf.Pointer); !ok {
				return fmt.Errorf("BTF pos parameter incompatible for %s", name)
			}
		}
		fmt.Printf("BTF %s: %+v\n", name, proto)
	}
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
	c, links, err := attach(path, uid)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := make(chan struct{})
	defer close(stop)
	if len(health) > 0 {
		go func() {
			for {
				values := map[string]uint64{}
				for index, name := range []string{"emitted", "ring_reserve_failed", "filtered", "map_update_failed", "connect_unclassified", "owner_missing", "owner_expired", "unknown_diagnostic_suppressed"} {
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
	for {
		item, err := reader.Read()
		if err != nil {
			return err
		}
		r, err := record.Decode(item.RawSample)
		if err != nil {
			return err
		}
		if err = consume(r); err != nil {
			return err
		}
	}
}
