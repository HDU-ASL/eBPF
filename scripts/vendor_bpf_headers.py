"""Vendor pinned libbpf headers from upstream; preserve their license notices."""
import hashlib
import json
import urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
out=ROOT/"agent/bpf/include/bpf";out.mkdir(parents=True,exist_ok=True)
files=["bpf_helpers.h","bpf_helper_defs.h","bpf_core_read.h","bpf_tracing.h"]
manifest=[]
for name in files:
    url="https://raw.githubusercontent.com/libbpf/libbpf/v1.6.2/src/"+name
    data=urllib.request.urlopen(url,timeout=30).read()
    (out/name).write_bytes(data)
    manifest.append({"file":name,"url":url,"sha256":hashlib.sha256(data).hexdigest(),"version":"libbpf-v1.6.2"})
(out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
print("vendored libbpf v1.6.2 headers with upstream notices")
