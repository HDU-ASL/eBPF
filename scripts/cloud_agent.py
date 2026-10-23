"""Create a protected, explicit cloud-VM Agent config without handling token values."""
import argparse
import json
import os
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


def configure(host_id, api_url, token_file, output, root=ROOT, service_exe=None, service_uid=None, service_name=None):
    host_id = str(uuid.UUID(host_id))
    url = urlsplit(api_url)
    if not api_url.startswith("https://") or any(c.isspace() or ord(c) < 32 for c in api_url) or url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or "?" in api_url or "#" in api_url or url.path not in ["", "/"]:
        raise ValueError("HTTPS root endpoint without credentials, query or fragment required")
    # Force port validation before creating any files.
    _ = url.port
    token_file, output = Path(token_file).resolve(), Path(output).resolve()
    if not token_file.is_file() or token_file.stat().st_size == 0:
        raise ValueError("existing nonempty protected token file required")
    if os.name == "posix" and token_file.stat().st_mode & 0o077:
        raise ValueError("token file must not grant group/other access; use mode 0600")
    profile = []
    if any(v is not None for v in [service_exe, service_uid, service_name]):
        if not all(v is not None for v in [service_exe, service_uid, service_name]):
            raise ValueError("service executable, dedicated uid and service name must be specified together")
        if not service_exe.startswith("/") or service_uid < 0 or service_uid > 4294967294 or not service_name.strip():
            raise ValueError("absolute executable, valid dedicated uid and nonempty service name required")
        profile = [{"exe": service_exe, "uid": service_uid, "service": service_name}]
    private = root / ".local"
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    private.chmod(0o700)
    state = private / "agent"
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    state.chmod(0o700)
    spool = state / "spool"
    spool.mkdir(exist_ok=True, mode=0o700)
    binary_object = root / "sensor_bpfel.o"
    if not binary_object.exists():
        binary_object = root / ".local/sensor_bpfel.o"
    if not binary_object.is_file():
        raise ValueError("packaged or built BPF object required")
    config = {"host_id": host_id, "api_url": api_url.rstrip("/"), "token_file": str(token_file),
              "spool_dir": str(spool), "bpf_object": str(binary_object.resolve()),
              "focus_uid": 4294967295, "service_profiles": profile}
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # O_EXCL preserves operator edits; never silently replace an enrolled host.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
    return {"config_file": str(output), "token_values": "not read or logged", "service_profile_count": len(profile)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--api-url", default="https://localhost:8443")
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--output", type=Path, default=ROOT / ".local/agent/config.json")
    parser.add_argument("--service-exe")
    parser.add_argument("--service-uid", type=int)
    parser.add_argument("--service-name")
    args = parser.parse_args()
    try:
        result = configure(args.host_id, args.api_url, args.token_file, args.output,
                           service_exe=args.service_exe, service_uid=args.service_uid, service_name=args.service_name)
    except (ValueError, OSError) as error:
        print(json.dumps({"status": "fail", "code": type(error).__name__, "detail": str(error)}))
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
