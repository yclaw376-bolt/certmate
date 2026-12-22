"""The master key, and everything encrypted with it.

The master key comes from CERTMATE_MASTER_KEY, or from a key file that only its
owner can read. Private keys are written to disk sealed with AES-256-GCM.
"""
import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class VaultError(RuntimeError):
    pass


def decode_master_key(text: str) -> bytes:
    text = text.strip()
    try:
        raw = bytes.fromhex(text) if len(text) == 64 else base64.urlsafe_b64decode(text.replace("+", "-").replace("/", "_"))
    except (ValueError, binascii.Error):
        raw = b""
    if len(raw) != 32:
        raise VaultError(
            "The master key must be 32 random bytes, written as base64 or hex. "
            "Make one with: python -m certmate_clone new-key"
        )
    return raw


def encode_master_key(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


# ---- owner-only files ----------------------------------------------------

def _windows_sid() -> str:
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe"
    out = subprocess.run([str(exe), "/user", "/fo", "csv", "/nh"], capture_output=True, check=True).stdout
    found = re.search(rb"S-1-[\d-]+", out)
    if not found:
        raise VaultError("Could not find out which Windows account is running CertMate Clone.")
    return found.group().decode()


def _windows_sddl(path: Path) -> str:
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    descriptor = ctypes.c_void_p()
    dacl_information = 4
    code = advapi.GetNamedSecurityInfoW(
        wintypes.LPCWSTR(str(path)), 1, dacl_information, None, None, None, None, ctypes.byref(descriptor)
    )
    if code:
        raise VaultError(f"Could not read the permissions of {path} (Windows error {code}).")
    text = wintypes.LPWSTR()
    try:
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, dacl_information, ctypes.byref(text), None
        ):
            raise VaultError(f"Could not read the permissions of {path}.")
        value = text.value or ""
        kernel.LocalFree(ctypes.cast(text, ctypes.c_void_p))
        return value
    finally:
        kernel.LocalFree(descriptor)


def is_owner_only(path: Path) -> bool:
    if sys.platform != "win32":
        info = path.stat()
        return info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
    sid = _windows_sid()
    mine = {sid, "LA"} if sid.endswith("-500") else {sid}
    entries = re.findall(r"\(([^)]*)\)", _windows_sddl(path))
    holders = {entry.split(";")[5] for entry in entries if entry.startswith("A")}
    return bool(holders) and holders <= mine


def restrict_to_owner(path: Path) -> None:
    if sys.platform != "win32":
        os.chmod(path, 0o600)
    else:
        exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"
        only_me = ["/inheritance:r", "/grant:r", f"*{_windows_sid()}:F"]
        # The first try keeps access given to others by name; /reset clears that too.
        for steps in ([only_me], [["/reset"], only_me]):
            for step in steps:
                if subprocess.run([str(exe), str(path), *step], capture_output=True).returncode:
                    raise VaultError(f"Could not limit {path} to its owner.")
            if is_owner_only(path):
                return
    if not is_owner_only(path):
        raise VaultError(f"{path} can be read by other accounts and its permissions could not be tightened.")


def write_owner_only(path: Path, data: bytes) -> None:
    """Create the file, close it to everyone else, and only then put the data in."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    restrict_to_owner(path)
    path.write_bytes(data)


# ---- the vault -----------------------------------------------------------

class Vault:
    def __init__(self, master_key: bytes, keys_dir: Path, source: str):
        self.master_key = master_key
        self.keys_dir = Path(keys_dir)
        self.source = source
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self._aead = AESGCM(self.derive("seal"))

    @classmethod
    def open(cls, data_dir: Path, env_key: str | None = None, key_file: Path | None = None) -> "Vault":
        data_dir = Path(data_dir)
        if env_key:
            return cls(decode_master_key(env_key), data_dir / "keys", "environment")
        path = Path(key_file) if key_file else data_dir / "master.key"
        if not path.exists():
            write_owner_only(path, encode_master_key(secrets.token_bytes(32)).encode())
        elif not is_owner_only(path):
            restrict_to_owner(path)
            print(f"Warning: other accounts could read {path}. It is now limited to its owner.", file=sys.stderr)
        return cls(decode_master_key(path.read_text()), data_dir / "keys", "file")

    def derive(self, purpose: str) -> bytes:
        return HKDF(hashes.SHA256(), 32, None, b"certmate-clone/" + purpose.encode()).derive(self.master_key)

    def fingerprint(self) -> str:
        """Tells whether the same master key is in use, without revealing it."""
        return hmac.new(self.derive("check"), b"certmate-clone", hashlib.sha256).hexdigest()

    def seal(self, data: bytes, label: str) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + self._aead.encrypt(nonce, data, label.encode())

    def unseal(self, blob: bytes, label: str) -> bytes:
        try:
            return self._aead.decrypt(blob[:12], blob[12:], label.encode())
        except InvalidTag:
            raise VaultError("This secret was encrypted with a different master key, or was altered.") from None

    # private keys on disk
    def _key_path(self, name: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9-]+", name):
            raise VaultError("Bad key name.")
        return self.keys_dir / f"{name}.key"

    def store_key(self, name: str, pem: bytes) -> None:
        path = self._key_path(name)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(self.seal(pem, f"key:{name}"))
            handle.flush()
            os.fsync(handle.fileno())

    def load_key(self, name: str) -> bytes:
        try:
            blob = self._key_path(name).read_bytes()
        except FileNotFoundError:
            raise VaultError("The private key file is missing.") from None
        return self.unseal(blob, f"key:{name}")

    def drop_key(self, name: str) -> None:
        self._key_path(name).unlink(missing_ok=True)
