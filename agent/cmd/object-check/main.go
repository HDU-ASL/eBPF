package main

import (
	"encoding/json"
	"fmt"
	"github.com/cilium/ebpf"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	spec, err := ebpf.LoadCollectionSpec(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	programs := map[string]string{}
	maps := map[string]uint32{}
	for name, p := range spec.Programs {
		programs[name] = p.SectionName
	}
	for name, m := range spec.Maps {
		maps[name] = m.MaxEntries
	}
	if len(programs) < 20 || maps["events"] != 8*1024*1024 || spec.Types == nil {
		fmt.Fprintln(os.Stderr, "ELF/BTF inventory incomplete")
		os.Exit(1)
	}
	data, _ := json.Marshal(map[string]interface{}{"programs": programs, "map_capacities": maps, "BTF": "present", "kernel_verifier": "not_run"})
	fmt.Println(string(data))
}
