package main

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"hostsec/agent/internal/spool"
)

func TestShutdownPersistsEntireDecodedQueueAndFinalPartialBatch(t *testing.T) {
	q, err := spool.Open(t.TempDir(), 8<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// More than a full production queue and a non-multiple of the batch size.
	// Closing the producer models a signal stopping the collector.
	events := make(chan json.RawMessage, 513)
	for i := 0; i < cap(events); i++ {
		events <- json.RawMessage(fmt.Sprintf(`{"event_id":"event-%d"}`, i))
	}
	close(events)
	if err := persistBatches(events, "epoch", q, time.Hour); err != nil {
		t.Fatal(err)
	}
	items, err := q.List()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range items {
		var batch struct {
			Events []struct {
				ID string `json:"event_id"`
			} `json:"events"`
		}
		if err := json.Unmarshal(item.Payload, &batch); err != nil {
			t.Fatal(err)
		}
		if len(batch.Events) > 100 {
			t.Fatal("batch limit exceeded")
		}
		for _, event := range batch.Events {
			if seen[event.ID] {
				t.Fatal("duplicated shutdown event")
			}
			seen[event.ID] = true
		}
	}
	if len(items) != 6 || len(seen) != 513 {
		t.Fatalf("shutdown lost decoded events: %d batches, %d events", len(items), len(seen))
	}
}

func TestShutdownReportsPersistenceFailureAndRecordsGap(t *testing.T) {
	q, err := spool.Open(t.TempDir(), 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan json.RawMessage, 1)
	events <- json.RawMessage(`{"event_id":"cannot-fit"}`)
	close(events)
	if err := persistBatches(events, "epoch", q, time.Hour); err == nil {
		t.Fatal("spool failure returned successful shutdown")
	}
	if q.Snapshot().Overflow != 1 || len(q.Snapshot().Missing) == 0 {
		t.Fatal("persistence failure lost its evidence gap")
	}
}
