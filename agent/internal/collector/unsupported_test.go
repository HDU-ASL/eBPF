//go:build !linux

package collector

import (
	"context"
	"testing"

	"hostsec/agent/internal/record"
)

func TestUnsupportedKernelNeverPublishesCollectorReady(t *testing.T) {
	ready := false
	err := RunContextWithReady(context.Background(), "", 0, func(record.Raw) error { return nil }, func() error {
		ready = true
		return nil
	})
	if err == nil || ready {
		t.Fatal("an unsupported kernel reported collector readiness")
	}
}
