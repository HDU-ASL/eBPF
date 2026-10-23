package collector

import (
	"context"

	"hostsec/agent/internal/record"
)

// Closing a ring reader is required to interrupt Read when the kernel is idle.
// Wait for the cancellation helper before the reader and BPF maps are released.
func readUntilCancelled(ctx context.Context, read func() ([]byte, error), closeReader func() error, consume func(record.Raw) error) error {
	finished, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			_ = closeReader()
		case <-finished:
		}
	}()
	defer func() { close(finished); <-stopped }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := read()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		r, err := record.Decode(data)
		if err != nil {
			return err
		}
		if err := consume(r); err != nil {
			return err
		}
	}
}
