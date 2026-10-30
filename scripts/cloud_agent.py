"""Create a protected, explicit cloud-VM Agent config without handling token values."""
import argparse
import json
import os
import posixpath
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import linked


def reject_linked_ancestors(path):
    for current in [path, *path.parents]:
        if linked(current):
            raise ValueError("linked Agent state/configuration paths rejected")


def validate_api_url(api_url):
    url = urlsplit(api_url)
    if not api_url.startswith("https://") or any(c.isspace() or ord(c) < 32 for c in api_url) or url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or "?" in api_url or "#" in api_url or url.path not in ["", "/"]:
        raise ValueError("HTTPS root endpoint without credentials, query or fragment required")
    # Force port validation before creating any files.
    if url.port is not None and url.port == 0:
        raise ValueError("HTTPS root endpoint must use a nonzero port")
    return url


def service_profile(service_exe, service_uid, service_name):
    if all(value is None for value in [service_exe, service_uid, service_name]):
        return []
    if any(value is None for value in [service_exe, service_uid, service_name]):
        raise ValueError("service executable, dedicated uid and service name must be specified together")
    if (not isinstance(service_exe, str) or not isinstance(service_name, str)
            or type(service_uid) is not int or not 0 <= service_uid <= 4294967294):
        raise ValueError("service profile requires string executable/name and a valid dedicated integer uid")
    try:
        service_exe.encode("utf-8")
        service_name.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("service profile strings must be valid UTF-8") from error
    if (not posixpath.isabs(service_exe) or posixpath.normpath(service_exe).strip("/") == ""
            or len(service_exe) > 4096 or "\x00" in service_exe):
        raise ValueError("service executable must be an absolute non-root Linux path of at most 4096 characters")
    if not service_name.strip() or len(service_name) > 256 or "\x00" in service_name:
        raise ValueError("service name must contain 1 to 256 characters and no NUL")
    return [{"exe": service_exe, "uid": service_uid, "service": service_name}]


def configure(host_id, api_url, token_file, output, root=ROOT, service_exe=None, service_uid=None, service_name=None):
    root = Path(root).resolve()
    host_id = str(uuid.UUID(host_id))
    validate_api_url(api_url)
    token_file, output = Path(token_file).resolve(), Path(output).absolute()
    if not token_file.is_file() or token_file.stat().st_size == 0:
        raise ValueError("existing nonempty protected token file required")
    if os.name == "posix" and token_file.stat().st_mode & 0o077:
        raise ValueError("token file must not grant group/other access; use mode 0600")
    profile = service_profile(service_exe, service_uid, service_name)
    private = root / ".local"
    state = private / "agent"
    spool = state / "spool"
    for path in [private, state, spool, output]:
        reject_linked_ancestors(path)
    if output.exists():
        raise FileExistsError("Agent configuration already exists")
    binary_object = root / "sensor_bpfel.o"
    if not binary_object.exists():
        binary_object = root / ".local/sensor_bpfel.o"
    if not binary_object.is_file():
        raise ValueError("packaged or built BPF object required")
    reject_linked_ancestors(binary_object)
    # Complete validation before creating/chmod'ing any state directories.
    for path in [private, state, spool]:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            path.chmod(0o700)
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
