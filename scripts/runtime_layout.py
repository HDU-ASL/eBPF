"""Resolve published Agent/helper paths without requiring a compiler on a VM."""
import hashlib
import json
import shutil
import subprocess
from pathlib import Path


def live_assets(root, out):
    root, out = Path(root), Path(out)
    agent = root / "host-agent" if (root / "host-agent").is_file() else root / "agent/bin/host-agent"
    if not agent.is_file():
        raise FileNotFoundError("Agent missing; use a release package or run agent-build")
    out.mkdir(parents=True, exist_ok=True)
    helper = out / "helper"
    published = root / "live-helper-linux-amd64"
    if published.is_file():
        shutil.copy2(published, helper)
        helper.chmod(0o700)
        origin = "packaged_helper"
    else:
        compiler = shutil.which("cc")
        if not compiler:
            raise FileNotFoundError("C compiler and packaged helper both absent")
        p = subprocess.run([compiler, "-O2", "-pthread", str(root / "tests/live/helper.c"), "-o", str(helper)], capture_output=True, text=True)
        (out / "helper-build.log").write_text(p.stdout + p.stderr, encoding="utf-8")
        if p.returncode:
            raise RuntimeError("live helper compilation failed; inspect helper-build.log")
        origin = "compiled_from_source"
    (out / "live-assets.json").write_text(json.dumps({"agent": str(agent), "helper_origin": origin, "agent_sha256": hashlib.sha256(agent.read_bytes()).hexdigest(), "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest()}, indent=2), encoding="utf-8")
    return agent, helper
