"""Bundle checked-in sources and sanitized evidence; never protected configs or DB dumps."""
import hashlib
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import public_content, public_filename, reject_links, reject_output_links, source_files


def bundle(root, out):
    root, out = Path(root), Path(out)
    for path in [out, out / "hostsec-delivery.zip", out / "bundle.json"]:
        reject_output_links(path)
    acceptance = root / "progress/final_acceptance.json"
    complete = json.loads(acceptance.read_text())["P0_complete"] if acceptance.is_file() else False
    if type(complete) is not bool:
        raise ValueError("acceptance completion flag must be boolean")
    files = []
    for path in source_files(root, ["agent", "backend", "contracts", "rules", "web", "tests", "scripts", "deploy", "experiments", "progress", "docs", "artifacts", ".github"], {"bin", "dist"}):
        if public_filename(path) and path.suffix.casefold() not in [".zip", ".exe", ".pdb", ".gz", ".tgz", ".tar", ".o"]:
            files.append(path)
    for name in ["README.md", "AGENTS.md", "Makefile", ".gitignore", ".dockerignore"]:
        path = root / name
        reject_links(path, root)
        if path.is_file():
            files.append(path)
    out.mkdir(parents=True, exist_ok=True)
    dest = out / "hostsec-delivery.zip"
    descriptor, temporary = tempfile.mkstemp(prefix=".hostsec-delivery-", suffix=".zip", dir=out)
    os.close(descriptor)
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for path in sorted(set(files)):
                name, data = path.relative_to(root).as_posix(), path.read_bytes()
                public_content(name, data)
                archive.writestr(name, data)
        # A validation/write failure never replaces an already completed delivery.
        os.replace(temporary, dest)
    finally:
        Path(temporary).unlink(missing_ok=True)
    result = {"file": str(dest.relative_to(root)) if dest.is_relative_to(root) else str(dest), "files": len(set(files)), "sha256": hashlib.sha256(dest.read_bytes()).hexdigest(), "excluded": ["private trees at every depth", "linked paths", "environment/secret files", "raw credentials", "PostgreSQL dumps", "nested archives", "Windows executable binaries"], "P0_complete": complete}
    (out / "bundle.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def main():
    try:
        result = bundle(ROOT, Path(os.getenv("EVIDENCE_DIR", ROOT / ".local")))
    except (OSError, ValueError) as error:
        print(json.dumps({"status": "fail", "error_type": type(error).__name__, "detail": str(error)}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
