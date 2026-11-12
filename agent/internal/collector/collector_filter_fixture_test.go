package collector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Compile the production filtering helper as native C. This establishes the
// scope policy only; verifier/attachment/counter wiring need real-kernel tests.
func TestCollectorExclusionPrecedesUIDAndWatchedScope(t *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "../../.."))
	compiler := "cc"
	args := []string{}
	if runtime.GOOS == "windows" {
		compiler = filepath.Join(root, ".tools/zig-x86_64-windows-0.14.1/zig.exe")
		if _, err := os.Stat(compiler); err != nil {
			t.Skip("native C fixture compiler unavailable; kernel verification remains unrun")
		}
		args = append(args, "cc")
	} else if _, err := exec.LookPath(compiler); err != nil {
		t.Skip("native C fixture compiler unavailable; kernel verification remains unrun")
	}
	output := filepath.Join(t.TempDir(), "collector-filter-fixture")
	if runtime.GOOS == "windows" {
		output += ".exe"
	}
	args = append(args, "-std=c11", "-Wall", "-Wextra", "-Werror",
		filepath.Join(root, "agent/bpf/tests/collector_filter_fixture.c"), "-o", output)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if data, err := exec.CommandContext(ctx, compiler, args...).CombinedOutput(); err != nil {
		t.Fatalf("C collector-filter fixture compile: %v\n%s", err, data)
	}
	data, err := exec.CommandContext(ctx, output).CombinedOutput()
	if err != nil {
		t.Fatalf("C collector-filter scope policy: %v\n%s", err, data)
	}
	if !strings.Contains(string(data), "collector_filter_fixture=pass; cases=20; kernel_verifier=not_run") {
		t.Fatalf("native fixture result not qualified as expected: %s", data)
	}
	t.Log(string(data))
}
