package collector

import (
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// The context slot indexes in the C fentry/fexit programs are only valid for
// these complete prototypes. CO-RE field relocation cannot repair a changed
// function prototype or a return value in a different slot.
func validatePrototype(name string, proto *btf.FuncProto) error {
	structurePointer := func(t btf.Type, name string) bool {
		p, ok := btf.UnderlyingType(t).(*btf.Pointer)
		if !ok {
			return false
		}
		s, ok := btf.UnderlyingType(p.Target).(*btf.Struct)
		return ok && s.Name == name
	}
	integer := func(t btf.Type, size uint32, signed bool) bool {
		i, ok := btf.UnderlyingType(t).(*btf.Int)
		return ok && i.Size == size && (i.Encoding&btf.Signed != 0) == signed
	}
	integerPointer := func(t btf.Type, size uint32) bool {
		p, ok := btf.UnderlyingType(t).(*btf.Pointer)
		return ok && integer(p.Target, size, true)
	}
	bytePointer := func(t btf.Type) bool {
		p, ok := btf.UnderlyingType(t).(*btf.Pointer)
		if !ok {
			return false
		}
		i, ok := btf.UnderlyingType(p.Target).(*btf.Int)
		return ok && i.Size == 1
	}
	if proto == nil {
		return fmt.Errorf("BTF signature incompatible for %s: no function prototype", name)
	}
	valid := false
	switch name {
	case "security_file_open":
		valid = len(proto.Params) == 1 && structurePointer(proto.Params[0].Type, "file") && integer(proto.Return, 4, true)
	case "vfs_read", "vfs_write":
		valid = len(proto.Params) == 4 && structurePointer(proto.Params[0].Type, "file") &&
			bytePointer(proto.Params[1].Type) && integer(proto.Params[2].Type, 8, false) &&
			integerPointer(proto.Params[3].Type, 8) && integer(proto.Return, 8, true)
	case "tcp_v4_connect":
		valid = len(proto.Params) == 3 && structurePointer(proto.Params[0].Type, "sock") &&
			structurePointer(proto.Params[1].Type, "sockaddr") && integer(proto.Params[2].Type, 4, true) && integer(proto.Return, 4, true)
	}
	if !valid {
		return fmt.Errorf("BTF signature incompatible for %s: refusing unsafe context slot interpretation", name)
	}
	return nil
}
