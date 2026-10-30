import json
import os
import subprocess
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.run import source_digest
source_before=source_digest(ROOT)
env=os.environ.copy();env["GOTOOLCHAIN"]="local"
out=Path(env.get("EVIDENCE_DIR",ROOT/".local"));out.mkdir(exist_ok=True)
p=subprocess.run([sys.executable,"scripts/bpf_build.py"],cwd=ROOT)
if p.returncode:raise SystemExit(p.returncode)
go=str(ROOT/".tools/go/bin/go.exe") if os.name=="nt" else "go"
import shutil
if os.name!="nt":
    env["GOPACKAGE"]="collector"
    p=subprocess.run([go,"run","github.com/cilium/ebpf/cmd/bpf2go","-no-strip","-cc",os.getenv("BPF_CC","clang"),"-target","bpfel","-type","hs_record","-cflags","-O2 -g -D__TARGET_ARCH_x86 -I../../bpf/include","sensor","../../bpf/sensor.bpf.c"],cwd=ROOT/"agent/internal/collector",env=env)
    if p.returncode:raise SystemExit(p.returncode)
    shutil.copy2(ROOT/"agent/internal/collector/sensor_bpfel.o",ROOT/".local/sensor_bpfel.o")
else:print('{"bpf2go":"not_run_platform","detail":"cilium 0.19.0 bpf2go excludes Windows; real Linux generation remains a gate"}')
cc=[str(ROOT/".tools/zig-x86_64-windows-0.14.1/zig.exe"),"cc","-target","x86_64-linux-musl"] if os.name=="nt" else ["cc"]
p=subprocess.run([*cc,"-O2","-pthread","tests/live/helper.c","-o",str(out/"live-helper-linux-amd64")],cwd=ROOT)
if p.returncode:raise SystemExit(p.returncode)
p=subprocess.run([go,"run","./cmd/object-check",str(ROOT/".local/sensor_bpfel.o")],cwd=ROOT/"agent",env=env)
if p.returncode:raise SystemExit(p.returncode)
for target in (["windows","linux"] if os.name=="nt" else ["linux"]):
    env.update(GOOS=target,GOARCH="amd64",CGO_ENABLED="0")
    path=out/("host-agent-"+target+"-amd64"+(".exe" if target=="windows" else ""))
    p=subprocess.run([go,"build","-trimpath","-o",str(path),"./cmd/host-agent"],cwd=ROOT/"agent",env=env)
    if p.returncode:raise SystemExit(p.returncode)
    if target=="linux":
        import shutil
        (ROOT/"agent/bin").mkdir(exist_ok=True)
        shutil.copy2(path,ROOT/"agent/bin/host-agent")
import shutil,hashlib
shutil.copy2(ROOT/".local/sensor_bpfel.o",out/"sensor_bpfel.o")
files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file() and p.suffix not in [".log",".json"]}
compiler_command=[str(ROOT/".tools/zig-x86_64-windows-0.14.1/zig.exe"),"version"] if os.name=="nt" else [os.getenv("BPF_CC","clang"),"--version"]
toolchain={"go":subprocess.check_output([go,"version"],env=env,text=True).strip(),"compiler":subprocess.check_output(compiler_command,text=True).strip()[:2048]}
generated={str(path.relative_to(ROOT).as_posix()):hashlib.sha256(path.read_bytes()).hexdigest() for path in (ROOT/"agent/internal/collector").glob("*_bpfel.*") if path.is_file() and path.suffix in [".go",".o"]}
source_after=source_digest(ROOT)
(out/"build.json").write_text(json.dumps({"artifacts":files,"generated_bpf2go_artifacts":generated,"source_sha256":source_before,"source_sha256_after":source_after,"source_changed_during_build":source_before!=source_after,"kernel_verification":"not_run","go":"1.24.7","cilium_ebpf":"0.19.0","compiler":"Zig 0.14.1" if os.name=="nt" else "target clang","actual_toolchain":toolchain},indent=2))
print(json.dumps({"compiled":files,"kernel_verification":"not_run"}))
