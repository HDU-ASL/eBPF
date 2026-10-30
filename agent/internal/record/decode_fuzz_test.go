package record

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

// Fuzz the binary trust boundary independently of a live kernel. Successful
// decoding must preserve every byte under a canonical little-endian round trip.
func FuzzDecode(f *testing.F) {
	gold, err := os.ReadFile(os.Getenv("ABI_FIXTURE"))
	if err != nil {
		f.Fatal("C ABI fixture is required: ", err)
	}
	if len(gold) != 4500 {
		f.Fatal("C ABI fixture has an unexpected width")
	}
	if _, err := Decode(gold); err != nil {
		f.Fatal("C ABI fixture was rejected: ", err)
	}
	f.Add(gold)
	for _, kind := range []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11} {
		seed := append([]byte(nil), gold...)
		binary.LittleEndian.PutUint32(seed[4:8], kind)
		f.Add(seed)
	}
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add(gold[:4499])
	f.Add(append(append([]byte(nil), gold...), 0))
	for _, change := range []func([]byte){
		func(b []byte) { binary.LittleEndian.PutUint16(b, 2) },
		func(b []byte) { binary.LittleEndian.PutUint16(b[2:4], 0) },
		func(b []byte) { binary.LittleEndian.PutUint32(b[4:8], 0) },
		func(b []byte) { binary.LittleEndian.PutUint16(b[130:132], 21) },
	} {
		seed := append([]byte(nil), gold...)
		change(seed)
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decode(data)
		if err != nil {
			return
		}
		var encoded bytes.Buffer
		if err := binary.Write(&encoded, binary.LittleEndian, r); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(encoded.Bytes(), data) {
			t.Fatal("successful decode changed the binary record")
		}
		// Native byte strings may contain NUL and invalid UTF-8. Display helpers
		// must remain bounded rather than reading past the decoded fixed arrays.
		if len(CString(r.Path[:])) > len(r.Path) || len(CString(r.Argv[:])) > len(r.Argv) {
			t.Fatal("unbounded record string")
		}
	})
}
