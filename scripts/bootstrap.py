"""Download project-local tools; never register services or change system settings."""
import hashlib
import json
import sys
import urllib.request
import zipfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"
TOOLS.mkdir(exist_ok=True)
sys.stdout.reconfigure(encoding="utf-8")
kind = sys.argv[1]
if kind == "go":
    version = "go1.24.7"
    entries = json.load(urllib.request.urlopen("https://go.dev/dl/?mode=json&include=all"))
    entry = next(f for v in entries if v["version"] == version for f in v["files"] if f["filename"] == version + ".windows-amd64.zip")
    url, digest = "https://go.dev/dl/" + entry["filename"], entry["sha256"]
elif kind == "postgres":
    url, digest = "https://get.enterprisedb.com/postgresql/postgresql-16.4-1-windows-x64-binaries.zip", None
elif kind == "zig":
    entries = json.load(urllib.request.urlopen("https://ziglang.org/download/index.json"))
    entry = entries["0.14.1"]["x86_64-windows"]
    url, digest = entry["tarball"], entry["shasum"]
else:
    raise SystemExit("unknown tool")
archive = TOOLS / (kind + ".zip")
for attempt in range(4):
    if archive.exists() and (not digest or hashlib.sha256(archive.read_bytes()).hexdigest() == digest):
        break
    print("Downloading", url, "attempt", attempt + 1, flush=True)
    try:
        urllib.request.urlretrieve(url, archive)
        break
    except urllib.error.ContentTooShortError:
        if attempt == 3:
            raise
        time.sleep(1)
actual = hashlib.sha256(archive.read_bytes()).hexdigest()
if digest and actual != digest:
    raise SystemExit("archive checksum mismatch")
with zipfile.ZipFile(archive) as z:
    for item in z.infolist():
        target = (TOOLS / item.filename).resolve()
        if not target.is_relative_to(TOOLS.resolve()):
            raise SystemExit("unsafe archive path")
    z.extractall(TOOLS)
receipt = {"tool": kind, "url": url, "sha256": actual, "upstream_checksum_verified": digest is not None}
(TOOLS / (kind + ".receipt.json")).write_text(json.dumps(receipt, indent=2))
print(json.dumps(receipt), flush=True)
