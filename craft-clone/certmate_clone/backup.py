"""One encrypted file with everything needed to start again elsewhere.

The passphrase is stretched with scrypt and the content sealed with AES-256-GCM.
The file includes the master key, so its passphrase protects every private key.
"""
import base64
import json
import re
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import clock
from .db import connect, transaction
from .errors import AppError
from .vault import decode_master_key, encode_master_key, write_owner_only

MAGIC = b"CMCBACKUP1\n"
MIN_PASSPHRASE = 12


def _key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(passphrase.encode())


def create(core, db, passphrase) -> bytes:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise AppError(f"The passphrase needs at least {MIN_PASSPHRASE} characters.")
    with transaction(db):
        names = [r["key_name"] for r in db.execute("SELECT key_name FROM ca UNION SELECT key_name FROM certificates")]
        keys = {n: base64.b64encode(core.vault._key_path(n).read_bytes()).decode() for n in names}
        content = {
            "version": 1, "created_at": clock.now(), "database": base64.b64encode(db.serialize()).decode(),
            "keys": keys, "master_key": encode_master_key(core.vault.master_key),
        }
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    sealed = AESGCM(_key(passphrase, salt)).encrypt(nonce, json.dumps(content).encode(), MAGIC)
    return MAGIC + salt + nonce + sealed


def read(blob: bytes, passphrase: str) -> dict:
    if not blob.startswith(MAGIC):
        raise AppError("This isn't a CertMate Clone backup.")
    body = blob[len(MAGIC):]
    try:
        return json.loads(AESGCM(_key(passphrase, body[:16])).decrypt(body[16:28], body[28:], MAGIC))
    except (InvalidTag, ValueError):
        raise AppError("Wrong passphrase, or the file is damaged.") from None


def restore(blob: bytes, passphrase: str, data_dir: Path, env_key: str | None = None, key_file: Path | None = None) -> None:
    """Into an empty data folder only: a restore never overwrites what's there."""
    content = read(blob, passphrase)
    data_dir = Path(data_dir)
    key_path = Path(key_file) if key_file else data_dir / "master.key"
    if (data_dir / "certmate.db").exists() or any((data_dir / "keys").glob("*")) or (not env_key and key_path.exists()):
        raise AppError(f"{data_dir} already holds data. Restore into an empty folder.")
    master = decode_master_key(content["master_key"])
    if env_key and decode_master_key(env_key) != master:
        raise AppError("CERTMATE_MASTER_KEY is a different key from the one in this backup.")
    if not all(re.fullmatch(r"[A-Za-z0-9-]+", name) for name in content["keys"]):
        raise AppError("The backup holds an unexpected file name.")
    keys_dir = data_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    if not env_key:
        write_owner_only(key_path, encode_master_key(master).encode())
    for name, data in content["keys"].items():
        (keys_dir / f"{name}.key").write_bytes(base64.b64decode(data))
    (data_dir / "certmate.db").write_bytes(base64.b64decode(content["database"]))
    db = connect(data_dir / "certmate.db")
    db.execute("DELETE FROM sessions")
    db.close()
