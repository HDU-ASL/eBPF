package normalize

import (
	"testing"

	"hostsec/agent/internal/contract"
)

// Keep process identity and operation semantics valid while mutating only
// bounded Linux argv/path byte buffers. Arbitrary process arguments must not
// terminate collection or produce an event outside the public contract.
func FuzzNormalizeExecArguments(f *testing.F) {
	f.Add([]byte("program\x00--api-key\x00fixture-canary\x00"), uint8(3), []byte("/bin/program\x00"))
	f.Add([]byte{0xff, 0xfe, 0, 1, 2, 3, 0}, uint8(2), []byte{0xff, 0})
	f.Add(make([]byte, 4096), uint8(20), make([]byte, 256))
	f.Fuzz(func(t *testing.T, args []byte, argc uint8, path []byte) {
		r := raw(2)
		r.Argc = uint16(argc % 21)
		copy(r.Argv[:], args)
		copy(r.Path[:], path)
		data, err := norm().Event(r)
		if err != nil {
			t.Fatalf("valid exec identity with arbitrary argument bytes failed: %v", err)
		}
		if err := contract.Validate(data); err != nil {
			t.Fatalf("normalizer returned an invalid public event: %v", err)
		}
	})
}
