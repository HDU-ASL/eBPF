"""Build a reproducible Linux VM release, excluding workstation state and secrets."""
import argparse
import gzip
import hashlib
import io
import json
import os
import struct
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import public_content, public_filename, reject_links, reject_output_links, source_files
from scripts.run import source_digest
PREFIX = "hostsec-0.1.0-linux-amd64"
FOLDERS = ["agent", "backend", "contracts", "deploy", "rules", "scripts", "tests", "web", "docs", "progress", "experiments"]
EXCLUDED = {".git", ".local", ".tools", ".venv", "node_modules", "__pycache__", "dist", "bin", "results", ".pytest_cache"}


def elf(path, machine):
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != machine:
        raise ValueError("unexpected ELF architecture: " + path.name)
    return data


def payloads(root):
    root = Path(root)
    files = {}
    for path in source_files(root, FOLDERS, EXCLUDED):
        relative = path.relative_to(root)
        if not public_filename(path) or path.suffix.casefold() in [".exe", ".pdb", ".o", ".zip", ".log", ".gz", ".tgz", ".tar"] or relative.as_posix() == "docs/env.lock.json":
            continue
        data = path.read_bytes()
        public_content(relative.as_posix(), data)
        files[relative.as_posix()] = (data, 0o644)
    for name in ["README.md", "AGENTS.md", "Makefile", ".dockerignore", ".gitignore"]:
        reject_links(root / name, root)
        if (root / name).is_file():
            data = (root / name).read_bytes()
            public_content(name, data)
            files[name] = (data, 0o644)
    return files


def package(root, build, output):
    root, build, output = Path(root), Path(build), Path(output)
    for path in [output, output / (PREFIX + ".tar.gz"), output / (PREFIX + ".tar.gz.sha256"), output / "release-manifest.json", output / "release-package.json"]:
        reject_output_links(path)
    files = payloads(root)
    required = {"host-agent": ("host-agent-linux-amd64", 62, 0o755),
                "sensor_bpfel.o": ("sensor_bpfel.o", 247, 0o644),
                "live-helper-linux-amd64": ("live-helper-linux-amd64", 62, 0o755)}
    build_manifest = json.loads((build / "build.json").read_text(encoding="utf-8"))
    source = source_digest(root)
    if build_manifest.get("source_sha256") != source or build_manifest.get("source_sha256_after") != source or build_manifest.get("source_changed_during_build") is not False:
        raise ValueError("build source identity is missing, changed, or does not match this checkout; rebuild before packaging")
    for destination, (name, machine, mode) in required.items():
        path = build / name
        data = elf(path, machine)
        digest = hashlib.sha256(data).hexdigest()
        if build_manifest["artifacts"].get(name) != digest:
            raise ValueError("artifact does not match build manifest: " + name)
        files[destination] = (data, mode)
    tree = hashlib.sha256()
    for name, (data, _) in sorted(files.items()):
        tree.update(name.encode());tree.update(data)
    metadata = {"release": PREFIX, "version": "0.1.0", "architecture": "linux-amd64", "payload_sha256": tree.hexdigest(), "build": build_manifest,
                "qualification": {"package": "validated", "kernel_load_attach": "not_run", "live_behavior": "not_run", "real_model": "not_run", "fresh_container_deployment": "not_run"},
                "requires": ["target Linux BTF and exact hook compatibility", "privileged native Agent on owned VM", "existing local Docker Compose for manager", "operator-provided private connectivity"],
                "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "mode": oct(mode)} for name, (data, mode) in sorted(files.items())}}
    files["release.json"] = (json.dumps(metadata, ensure_ascii=False, indent=2).encode(), 0o644)
    sums = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n" for name, (data, _) in sorted(files.items()))
    files["SHA256SUMS"] = (sums.encode(), 0o644)
    output.mkdir(parents=True, exist_ok=True)
    archive = output / (PREFIX + ".tar.gz")
    # Stable ordering, owners, timestamps and gzip header make identical inputs reproducible.
    descriptor, temporary = tempfile.mkstemp(prefix=".hostsec-release-", suffix=".tar.gz", dir=output)
    try:
        with os.fdopen(descriptor, "wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    for name, (data, mode) in sorted(files.items()):
                        member = tarfile.TarInfo(PREFIX + "/" + name)
                        member.size, member.mode, member.mtime = len(data), mode, 0
                        member.uid = member.gid = 0
                        tar.addfile(member, io.BytesIO(data))
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(temporary, archive)
    finally:
        Path(temporary).unlink(missing_ok=True)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / (archive.name + ".sha256")).write_text(digest + "  " + archive.name + "\n", encoding="utf-8")
    (output / "release-manifest.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    result = {"archive": archive.name, "sha256": digest, "files": len(files), "architecture": "linux-amd64", "P0_complete": False, "contains_credentials": False, "runtime_qualification": "not_run"}
    (output / "release-package.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path(os.environ.get("EVIDENCE_DIR", ROOT / ".local")))
    parser.add_argument("--output", type=Path, default=Path(os.environ.get("EVIDENCE_DIR", ROOT / ".local/release")))
    args = parser.parse_args()
    try:
        result = package(ROOT, args.build_dir, args.output)
    except (OSError, ValueError, KeyError) as error:
        print(json.dumps({"status": "fail", "error_type": type(error).__name__, "detail": str(error)}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
