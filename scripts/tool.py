"""Invoke isolated toolchains with correct working directories and ABI evidence."""
import os
import subprocess
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
NODE=Path.home()/".cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe"
PNPM=Path.home()/".cache/codex-runtimes/codex-primary-runtime/dependencies/bin/fallback/pnpm.cmd"
sys.stdout.reconfigure(encoding="utf-8")
kind,*args=sys.argv[1:]
env=os.environ.copy()
env["PYTHONUTF8"]="1"
env["GOTOOLCHAIN"]="local"
if kind=="c-abi":
    out=Path(env.get("EVIDENCE_DIR",str(ROOT/".local")))
    out.mkdir(parents=True,exist_ok=True)
    cc=ROOT/".tools/zig-x86_64-windows-0.14.1/zig.exe"
    if os.name=="nt":
        command=[str(cc),"cc","tests/contracts/abi_fixture.c","-o",str(out/"abi_fixture.exe")]
        executable=out/"abi_fixture.exe"
    else:
        command=["cc","tests/contracts/abi_fixture.c","-o",str(out/"abi_fixture")]
        executable=out/"abi_fixture"
    p=subprocess.run(command,cwd=ROOT)
    if p.returncode:raise SystemExit(p.returncode)
    golden=ROOT/"contracts/abi-v1.bin"
    raise SystemExit(subprocess.run([str(executable),str(golden)],cwd=ROOT).returncode)
if kind=="go":
    exe=ROOT/".tools/go/bin/go.exe" if os.name=="nt" else Path("go")
    env["ABI_FIXTURE"]=str(ROOT/"contracts/abi-v1.bin")
    command=[str(exe),*args]
    cwd=ROOT/"agent"
elif kind=="web":
    env["PATH"]=str(NODE.parent)+os.pathsep+env["PATH"]
    command=["cmd.exe","/d","/c",str(PNPM),*args] if os.name=="nt" else ["pnpm",*args]
    cwd=ROOT/"web"
else:raise SystemExit("unknown tool")
raise SystemExit(subprocess.run(command,cwd=cwd,env=env).returncode)
