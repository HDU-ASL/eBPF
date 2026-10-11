package record

import (
	"bytes"
	"encoding/binary"
	"errors"
)

type Raw struct {
	Version          uint16
	Length           uint16
	Kind             uint32
	MonoNS           uint64
	TGID             uint32
	TID              uint32
	LeaderStartNS    uint64
	ParentTGID       uint32
	UID              uint32
	EUID             uint32
	Flags            uint32
	KernelExecID     uint32
	OldPID           uint32
	ParentStartNS    uint64
	DevMajor         uint32
	DevMinor         uint32
	Inode            uint64
	MountID          uint64
	SocketKey        uint64
	SocketGeneration uint64
	Return           int64
	Aux0             uint64
	Aux1             uint64
	Port             uint16
	Argc             uint16
	Comm             [16]byte
	Path             [256]byte
	Argv             [4096]byte
}

func Decode(data []byte) (Raw, error) {
	var r Raw
	if len(data) != binary.Size(r) {
		return r, errors.New("record length differs from ABI v1")
	}
	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &r); err != nil {
		return r, err
	}
	if r.Version != 1 || int(r.Length) != len(data) || r.Kind < 1 || r.Kind > 11 || r.Argc > 20 {
		return r, errors.New("invalid record header")
	}
	return r, nil
}

func CString(data []byte) string {
	if at := bytes.IndexByte(data, 0); at >= 0 {
		return string(data[:at])
	}
	return string(data)
}
