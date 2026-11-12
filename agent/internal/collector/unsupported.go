//go:build !linux

package collector

import (
	"context"
	"fmt"
	"hostsec/agent/internal/record"
)

func Run(path string, uid uint32, consume func(record.Raw) error, health ...func(map[string]uint64)) error {
	return fmt.Errorf("BLOCKED_KERNEL: Linux eBPF cannot run on this operating system")
}
func RunContext(ctx context.Context, path string, uid uint32, consume func(record.Raw) error, health ...func(map[string]uint64)) error {
	return Run(path, uid, consume, health...)
}
func RunContextWithReady(ctx context.Context, path string, uid uint32, consume func(record.Raw) error, ready func() error, health ...func(map[string]uint64)) error {
	return Run(path, uid, consume, health...)
}
func Doctor(path string) error {
	return fmt.Errorf("BLOCKED_KERNEL: Linux BTF/tracefs unavailable on this operating system")
}
