"""Pause a completed, stopped live lab so the local analyzer can freeze evidence.

The gate authorizes no host command. Its only effect is to defer the existing
compare-and-swap rule restoration for at most ten minutes.
"""
import json
import time
from pathlib import Path


def hold_for_analysis(out, payload, seconds, *, clock=time.monotonic, sleep=time.sleep):
    if type(seconds) is not int or not 0 <= seconds <= 600:
        raise ValueError("live_handoff_hold_out_of_range")
    if not seconds:
        return
    out = Path(out)
    handoff, release = out / "fullflow-handoff.json", out / "fullflow-release.json"
    if handoff.exists() or release.exists():
        raise FileExistsError("live_handoff_requires_fresh_run")
    document = {**payload, "run_name": out.name, "run_id":out.name, "space":"live", "collection_stopped": True,
                "phase": "awaiting_local_analysis", "hold_seconds": seconds}
    temporary = handoff.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(handoff)
    deadline = clock() + seconds
    while clock() < deadline:
        if release.is_file():
            if release.stat().st_size > 1024:
                raise ValueError("live_handoff_release_invalid")
            response = json.loads(release.read_text(encoding="utf-8"))
            if response != {"run_name": out.name, "release": True}:
                raise ValueError("live_handoff_release_invalid")
            (out / "fullflow-handoff-status.json").write_text(
                json.dumps({"status": "released", "run_name": out.name}), encoding="utf-8")
            return
        sleep(.25)
    (out / "fullflow-handoff-status.json").write_text(
        json.dumps({"status": "timed_out", "run_name": out.name}), encoding="utf-8")
    raise TimeoutError("live_analysis_handoff_timeout; existing rule restoration still applies")
