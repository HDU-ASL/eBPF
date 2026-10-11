"""Read-only OOXML extraction of the supplied implementation requirements."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "sources"
OUT.mkdir(parents=True, exist_ok=True)
manifest = []
for arg in sys.argv[1:]:
    source = Path(arg)
    data = source.read_bytes()
    with zipfile.ZipFile(source) as archive:
        root = ET.fromstring(archive.read("word/document.xml"))
        ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
        lines = []
        for element in root.find("w:body", ns):
            if element.tag.endswith("}p"):
                lines.append("".join(t.text or "" for t in element.findall(".//w:t", ns)))
            elif element.tag.endswith("}tbl"):
                for row in element.findall("w:tr", ns):
                    lines.append(" | ".join("".join(t.text or "" for t in cell.findall(".//w:t", ns)) for cell in row.findall("w:tc", ns)))
    output = OUT / (source.stem + ".txt")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest.append({"source": str(source), "sha256": hashlib.sha256(data).hexdigest(), "extracted": str(output.relative_to(ROOT)), "lines": len(lines)})
(OUT / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")
print(json.dumps(manifest, ensure_ascii=False, indent=2))
