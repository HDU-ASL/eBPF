package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReadinessIncludesExactCollectorIdentityAndPreservesExistingEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ready.json")
	if err := writeReady(path, "fixture-host", "fixture-epoch"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(data, &body); err != nil {
		t.Fatal(err)
	}
	if body["pid"] != float64(os.Getpid()) || body["host_id"] != "fixture-host" || body["agent_epoch"] != "fixture-epoch" || body["stage"] != "probes_attached_ring_reader_open" {
		t.Fatalf("wrong ready identity: %v", body)
	}
	if err := writeReady(path, "other-host", "other-epoch"); err == nil {
		t.Fatal("a later collector overwrote existing readiness evidence")
	}
	unchanged, _ := os.ReadFile(path)
	if string(unchanged) != string(data) {
		t.Fatal("existing readiness marker changed")
	}
}
