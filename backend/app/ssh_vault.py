"""Explicitly provisioned SSH credential encryption; never generates a key."""
import ctypes
import json
import os
from pathlib import Path
import stat

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KEY_FILE = ROOT / ".local" / "ssh-vault.key"


class VaultError(Exception):
    def __init__(self, code, status=503):
        self.code, self.status = code, status


def _linked(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def _windows_acl_private(path):
    """Conservatively allow only process user, SYSTEM and Administrators ACEs."""
    from ctypes import wintypes as w
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.c_void_p

    class SIDAttributes(ctypes.Structure):
        _fields_ = [("sid", pointer), ("attributes", w.DWORD)]

    class ACLHeader(ctypes.Structure):
        _fields_ = [("revision", w.BYTE), ("reserved", w.BYTE), ("size", w.WORD), ("count", w.WORD), ("reserved2", w.WORD)]

    advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    advapi.OpenProcessToken.restype = w.BOOL
    advapi.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, pointer, w.DWORD, ctypes.POINTER(w.DWORD)]
    advapi.GetTokenInformation.restype = w.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(w.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = w.BOOL
    advapi.GetNamedSecurityInfoW.argtypes = [w.LPWSTR, ctypes.c_int, w.DWORD, ctypes.POINTER(pointer), pointer, ctypes.POINTER(pointer), pointer, ctypes.POINTER(pointer)]
    advapi.GetNamedSecurityInfoW.restype = w.DWORD
    advapi.GetAce.argtypes = [pointer, w.DWORD, ctypes.POINTER(pointer)]
    advapi.GetAce.restype = w.BOOL
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.LocalFree.argtypes = [pointer]
    kernel.LocalFree.restype = pointer
    kernel.CloseHandle.argtypes = [w.HANDLE]

    def sid_text(sid):
        text = w.LPWSTR()
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise OSError()
        try:
            return text.value
        finally:
            kernel.LocalFree(ctypes.cast(text, pointer))

    token_handle, descriptor = w.HANDLE(), pointer()
    try:
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token_handle)):
            return False
        needed = w.DWORD()
        advapi.GetTokenInformation(token_handle, 1, None, 0, ctypes.byref(needed))
        if not 1 <= needed.value <= 65536:
            return False
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(token_handle, 1, buffer, needed, ctypes.byref(needed)):
            return False
        current = sid_text(ctypes.cast(buffer, ctypes.POINTER(SIDAttributes)).contents.sid)
        allowed = {current, "S-1-5-18", "S-1-5-32-544"}
        owner, dacl = pointer(), pointer()
        if advapi.GetNamedSecurityInfoW(str(path), 1, 5, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor)):
            return False
        if not dacl or sid_text(owner) not in allowed:
            return False
        header = ctypes.cast(dacl, ctypes.POINTER(ACLHeader)).contents
        for index in range(header.count):
            ace = pointer()
            if not advapi.GetAce(dacl, index, ctypes.byref(ace)):
                return False
            kind = ctypes.c_ubyte.from_address(ace.value).value
            flags = ctypes.c_ubyte.from_address(ace.value + 1).value
            if flags & 8 or kind == 1:  # inherit-only or a deny ACE grants nothing
                continue
            if kind != 0:  # Unsupported conditional/object grants fail closed.
                return False
            mask = w.DWORD.from_address(ace.value + 4).value
            sensitive = 0xC00F0007 | 0x10000000
            if mask & sensitive and sid_text(pointer(ace.value + 8)) not in allowed:
                return False
        return True
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)
        if token_handle:
            kernel.CloseHandle(token_handle)


def _read_key_file(path, explicit=False):
    path = Path(path).absolute()
    if any(_linked(part) for part in [path, *path.parents]):
        raise ValueError()
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= 128:
        raise ValueError()
    if os.name == "nt":
        if not _windows_acl_private(path):
            raise ValueError()
    elif os.name == "posix":
        mode = stat.S_IMODE(before.st_mode)
        mounted_secret = explicit and path.parent == Path("/run/secrets") and mode == 0o444
        if before.st_uid not in {0, os.geteuid()} or (not mounted_secret and mode & 0o077) or mode & 0o222 and mode != 0o600:
            raise ValueError()
        if stat.S_IMODE(path.parent.stat().st_mode) & 0o022:
            raise ValueError()
    else:
        raise ValueError()
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened) or any(_linked(part) for part in [path, *path.parents]):
            raise ValueError()
        return stream.read(129).strip()


def load_cipher():
    """Read configured material only; a missing/invalid key never gets replaced."""
    try:
        if "SSH_VAULT_KEY" in os.environ:
            key = os.environ["SSH_VAULT_KEY"].encode("ascii")
        elif "SSH_VAULT_KEY_FILE" in os.environ:
            key = _read_key_file(os.environ["SSH_VAULT_KEY_FILE"], explicit=True)
        else:
            key = _read_key_file(DEFAULT_KEY_FILE)
        return Fernet(key)
    except Exception:
        raise VaultError("ssh_vault_unavailable") from None


def encrypt_password(cipher, password, binding):
    try:
        document = {"version": 1, "binding": binding, "password": password}
        return cipher.encrypt(json.dumps(document, sort_keys=True, ensure_ascii=False).encode("utf-8")).decode("ascii")
    except Exception:
        raise VaultError("ssh_vault_unavailable") from None


def decrypt_password(cipher, ciphertext, binding):
    try:
        if not isinstance(ciphertext, str) or not 1 <= len(ciphertext) <= 32768:
            raise ValueError()
        document = json.loads(cipher.decrypt(ciphertext.encode("ascii")))
        if not isinstance(document, dict) or set(document) != {"version", "binding", "password"}:
            raise ValueError()
        if type(document["version"]) is not int or document["version"] != 1 or document["binding"] != binding:
            raise ValueError()
        password = document["password"]
        if not isinstance(password, str) or not 1 <= len(password) <= 4096 or "\0" in password:
            raise ValueError()
        password.encode("utf-8")
        return password
    except Exception:
        raise VaultError("ssh_saved_credential_invalid", 409) from None
