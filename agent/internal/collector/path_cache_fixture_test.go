package collector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Exercise the same C cache policy used by security_open with deterministic
// helper failures. Kernel pointer verification/load/attach remain separate gates.
func TestObservedPathCacheInvalidatesOnHelperFailure(t *testing.T) {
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
	output := filepath.Join(t.TempDir(), "path-cache-fixture")
	if runtime.GOOS == "windows" {
		output += ".exe"
	}
	args = append(args, filepath.Join(root, "agent/bpf/tests/path_cache_fixture.c"), "-o", output)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if data, err := exec.CommandContext(ctx, compiler, args...).CombinedOutput(); err != nil {
		t.Fatalf("C fixture compile: %v\n%s", err, data)
	}
	if data, err := exec.CommandContext(ctx, output).CombinedOutput(); err != nil {
		t.Fatalf("C path-cache policy: %v\n%s", err, data)
	} else {
		t.Log(string(data))
	}
}
