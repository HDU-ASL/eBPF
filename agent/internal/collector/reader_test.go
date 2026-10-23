package collector

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"hostsec/agent/internal/record"
)

func TestCancellationInterruptsIdleKernelReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	closed, reading := make(chan struct{}), make(chan struct{})
	var once sync.Once
	done := make(chan error, 1)
	go func() {
		done <- readUntilCancelled(ctx, func() ([]byte, error) {
			close(reading)
			<-closed
			return nil, io.EOF
		}, func() error { once.Do(func() { close(closed) }); return nil }, func(record.Raw) error {
			t.Error("idle reader manufactured an event")
			return nil
		})
	}()
	<-reading
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("signal left the idle kernel reader blocked")
	}
}

func TestReaderFailureIsNotSuccessfulShutdown(t *testing.T) {
	want := errors.New("ring poll failed")
	err := readUntilCancelled(context.Background(), func() ([]byte, error) { return nil, want }, func() error { return nil }, func(record.Raw) error { return nil })
	if !errors.Is(err, want) {
		t.Fatalf("reader error was hidden: %v", err)
	}
}
