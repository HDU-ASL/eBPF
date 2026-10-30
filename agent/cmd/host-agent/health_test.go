package main

import (
	"encoding/json"
	"hostsec/agent/internal/spool"
	"testing"
)

func TestLossHistoryCannotMakeHeartbeatExceedItsOwnLimit(t *testing.T) {
	m := spool.Metrics{Missing: []map[string]interface{}{}}
	for i := 0; i < 100; i++ {
		m.Missing = append(m.Missing, map[string]interface{}{"observed_at_unix_ns": int64(1793330000000000000 + i), "reason": "collector_cancelled_kernel_buffer_unread"})
	}
	data, err := heartbeatPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 12*1024 {
		t.Fatalf("healthy reporting stopped after losses: %d byte heartbeat", len(data))
	}
	var body map[string]interface{}
	_ = json.Unmarshal(data, &body)
	if len(body["missing_intervals"].([]interface{})) == 0 {
		t.Fatal("loss compaction falsely reported a gap-free interval")
	}
	if len(m.Missing) != 100 {
		t.Fatal("network response mutated durable loss history")
	}
}
