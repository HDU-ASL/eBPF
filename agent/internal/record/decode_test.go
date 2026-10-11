package record

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestCABI(t *testing.T) {
	path := os.Getenv("ABI_FIXTURE")
	if path == "" {
		t.Fatal("ABI_FIXTURE missing; compile C golden first")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if r.MonoNS != 9007199254740993 || r.Inode != 9007199254740997 || r.Return != 64 || r.Flags&1 == 0 || CString(r.Path[:]) != "/x" {
		t.Fatalf("C/Go mismatch: %+v", r)
	}
	bad := append([]byte{}, data...)
	binary.LittleEndian.PutUint16(bad, 2)
	if _, err = Decode(bad); err == nil {
		t.Fatal("unknown version accepted")
	}
	if _, err = Decode(data[:len(data)-1]); err == nil {
		t.Fatal("truncated record accepted")
	}
}
