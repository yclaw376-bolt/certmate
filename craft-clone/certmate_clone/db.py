import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin')), created_at INTEGER NOT NULL, last_login INTEGER);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, username TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('viewer','operator','admin')),
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, expires_at INTEGER, last_used INTEGER);
CREATE TABLE IF NOT EXISTS ca (
  id INTEGER PRIMARY KEY CHECK (id = 1), pem TEXT NOT NULL, key_name TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS certificates (
  id TEXT PRIMARY KEY, common_name TEXT NOT NULL, sans TEXT NOT NULL, usage TEXT NOT NULL, key_type TEXT NOT NULL,
  days INTEGER NOT NULL, auto_renew INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '',
  pem TEXT NOT NULL, serial TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL, key_name TEXT NOT NULL,
  not_before INTEGER NOT NULL, not_after INTEGER NOT NULL, created_at INTEGER NOT NULL, renewed_at INTEGER,
  revoked_at INTEGER, revoke_reason TEXT, renew_error TEXT,
  deploy_tls TEXT, deploy_dns TEXT, deploy_checked_at INTEGER);
CREATE TABLE IF NOT EXISTS superseded (
  serial TEXT PRIMARY KEY, certificate_id TEXT NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  pem TEXT NOT NULL, fingerprint TEXT NOT NULL, not_before INTEGER NOT NULL, not_after INTEGER NOT NULL,
  replaced_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS revocations (
  serial TEXT PRIMARY KEY, common_name TEXT NOT NULL, revoked_at INTEGER NOT NULL, reason TEXT NOT NULL,
  not_after INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL, fingerprint TEXT, error TEXT,
  checked_at INTEGER, created_at INTEGER NOT NULL, UNIQUE (host, port));
CREATE TABLE IF NOT EXISTS discovered (
  fingerprint TEXT PRIMARY KEY, pem TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS snoozes (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, notification TEXT NOT NULL,
  until INTEGER NOT NULL, PRIMARY KEY (user_id, notification));
CREATE TABLE IF NOT EXISTS announced (notification TEXT PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS activity (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  kind TEXT NOT NULL, name TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS activity_no_update BEFORE UPDATE ON activity
  BEGIN SELECT RAISE(ABORT, 'the activity log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS activity_no_delete BEFORE DELETE ON activity
  BEGIN SELECT RAISE(ABORT, 'the activity log is append-only'); END;
"""

DEFAULTS = {
    "default_days": 90,
    "renewal_threshold_days": 30,
    "auto_renew_enabled": True,
    "default_auto_renew": True,
    "default_key_type": "rsa-2048",
    "contact_email": "",
    "onboarding_done": False,
}


def connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path, isolation_level=None, timeout=15, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


@contextmanager
def transaction(db: sqlite3.Connection):
    """All or nothing. Takes the write lock first, so read-then-write is safe."""
    if db.in_transaction:
        yield db
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


def get_setting(db, name, default=None):
    row = db.execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone()
    if row:
        return json.loads(row["value"])
    return DEFAULTS.get(name, default)


def set_setting(db, name, value):
    db.execute(
        "INSERT INTO settings (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        (name, json.dumps(value)),
    )
