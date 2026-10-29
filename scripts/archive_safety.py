"""Shared source/evidence traversal that never follows links or private trees."""
import re
from pathlib import Path

PRIVATE_PARTS = {".git", ".local", ".tools", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}
PRIVATE_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".dump", ".db", ".sqlite", ".sqlite3", ".pyc"}


def linked(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def reject_output_links(path):
    path = Path(path).absolute()
    if any(linked(current) for current in [path, *path.parents]):
        raise ValueError("linked archive output rejected")


def reject_links(path, root):
    root, path = Path(root), Path(path)
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if linked(current):
            raise ValueError("linked path not allowed in archive: " + current.relative_to(root).as_posix())
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("archive source escapes repository")


def source_files(root, folders, excluded_parts=()):
    root = Path(root)
    excluded = PRIVATE_PARTS | {part.casefold() for part in excluded_parts}
    for folder in folders:
        pending = [root / folder]
        while pending:
            path = pending.pop()
            relative = path.relative_to(root)
            if any(part.casefold() in excluded or (part.casefold().startswith(".env") and part.casefold() != ".env.example") for part in relative.parts):
                continue
            reject_links(path, root)
            if path.is_dir():
                pending.extend(reversed(sorted(path.iterdir())))
            elif path.is_file():
                yield path


def public_filename(path):
    path = Path(path)
    name = path.name.casefold()
    if name.startswith(".env") and name != ".env.example":
        return False
    return path.suffix.casefold() not in PRIVATE_SUFFIXES


def public_content(name, data):
    # Native code's packed string table is not a text log/token record.
    if data.startswith(b"\x7fELF"):
        return
    if re.search(rb"Bearer [A-Za-z0-9._~+/-]{16,}", data):
        raise ValueError("unredacted bearer in archive source: " + name)
    if re.search(rb"-----BEGIN (?:(?:RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----[\r\n]+", data):
        raise ValueError("private key in archive source: " + name)
