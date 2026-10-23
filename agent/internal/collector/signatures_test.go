package collector

import (
	"testing"

	"github.com/cilium/ebpf/btf"
)

func prototypes() map[string]*btf.FuncProto {
	i32 := &btf.Int{Size: 4, Encoding: btf.Signed}
	i64 := &btf.Int{Size: 8, Encoding: btf.Signed}
	u64 := &btf.Int{Size: 8}
	pointer := func(t btf.Type) btf.Type { return &btf.Pointer{Target: t} }
	file := pointer(&btf.Struct{Name: "file"})
	buffer := pointer(&btf.Const{Type: &btf.Int{Size: 1, Encoding: btf.Char}})
	io := func() *btf.FuncProto {
		return &btf.FuncProto{Return: &btf.Typedef{Name: "ssize_t", Type: i64}, Params: []btf.FuncParam{
			{Type: file}, {Type: buffer}, {Type: u64}, {Type: pointer(&btf.Typedef{Name: "loff_t", Type: i64})},
		}}
	}
	return map[string]*btf.FuncProto{
		"security_file_open": {Return: i32, Params: []btf.FuncParam{{Type: file}}},
		"vfs_read":           io(), "vfs_write": io(),
		"tcp_v4_connect": {Return: i32, Params: []btf.FuncParam{
			{Type: pointer(&btf.Struct{Name: "sock"})}, {Type: pointer(&btf.Struct{Name: "sockaddr"})}, {Type: i32},
		}},
	}
}

func TestP0BTFPrototypesAndQualifiers(t *testing.T) {
	for name, proto := range prototypes() {
		if err := validatePrototype(name, proto); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectChangedContextSlotsBeforeLoad(t *testing.T) {
	cases := []struct {
		name string
		edit func(*btf.FuncProto)
	}{
		{"vfs_read", func(p *btf.FuncProto) { p.Params = append(p.Params, btf.FuncParam{Type: p.Return}) }},
		{"vfs_read", func(p *btf.FuncProto) { p.Return = &btf.Int{Size: 4, Encoding: btf.Signed} }},
		{"vfs_write", func(p *btf.FuncProto) { p.Return = &btf.Int{Size: 8} }},
		{"vfs_write", func(p *btf.FuncProto) { p.Params[2].Type = &btf.Int{Size: 4} }},
		{"vfs_read", func(p *btf.FuncProto) {
			p.Params[3].Type = &btf.Pointer{Target: &btf.Int{Size: 4, Encoding: btf.Signed}}
		}},
		{"security_file_open", func(p *btf.FuncProto) { p.Params[0].Type = &btf.Pointer{Target: &btf.Struct{Name: "inode"}} }},
		{"tcp_v4_connect", func(p *btf.FuncProto) { p.Params[1].Type = &btf.Pointer{Target: &btf.Struct{Name: "sockaddr_in"}} }},
		{"tcp_v4_connect", func(p *btf.FuncProto) { p.Params[2].Type = &btf.Int{Size: 8, Encoding: btf.Signed} }},
	}
	for _, tc := range cases {
		p := prototypes()[tc.name]
		tc.edit(p)
		if err := validatePrototype(tc.name, p); err == nil {
			t.Errorf("accepted incompatible prototype: %s %+v", tc.name, p)
		}
	}
}
