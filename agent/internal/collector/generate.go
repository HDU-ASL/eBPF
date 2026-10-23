package collector

// Linux builder requires fixed clang and the pinned vendored headers.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -no-strip -cc clang -target bpfel -type hs_record -cflags "-O2 -g -D__TARGET_ARCH_x86 -I../../bpf/include" sensor ../../bpf/sensor.bpf.c
