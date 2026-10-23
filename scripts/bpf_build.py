import subprocess
import sys
import os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
out=ROOT/".local";out.mkdir(exist_ok=True)
cc=ROOT/".tools/zig-x86_64-windows-0.14.1/zig.exe"
args=[str(cc),"cc","-target","bpfel-freestanding","-O2","-g","-D__TARGET_ARCH_x86","-Iagent/bpf/include","-c","agent/bpf/sensor.bpf.c","-o",str(out/"sensor_bpfel.o")] if sys.platform=="win32" else [os.getenv("BPF_CC","clang"),"-target","bpfel","-O2","-g","-D__TARGET_ARCH_x86","-Iagent/bpf/include","-c","agent/bpf/sensor.bpf.c","-o",str(out/"sensor_bpfel.o")]
p=subprocess.run(args,cwd=ROOT);raise SystemExit(p.returncode)
