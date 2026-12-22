"""Append-only activity log.

Each entry carries a keyed hash of its own content and of the entry before it,
so changing, removing or reordering entries is found by verify(). The newest
hash is also kept apart from the log, which catches entries cut off the end.
"""
import hashlib
import hmac
import json
import re

from . import clock
from .db import get_setting, set_setting, transaction

START = "0" * 64
_SECRET_NAME = re.compile(r"passw|passphrase|secret|token|private_key|key_pem|webhook_url", re.I)
_SECRET_VALUE = re.compile(r"PRIVATE KEY|cmc_[A-Za-z0-9_-]{8}")


def _digest(key: bytes, row: dict) -> str:
    fields = [row[k] for k in ("id", "ts", "actor", "action", "kind", "name", "details", "prev_hash")]
    return hmac.new(key, json.dumps(fields, ensure_ascii=False).encode(), hashlib.sha256).hexdigest()


def _head_seal(key: bytes, count: int, last: str) -> str:
    return hmac.new(key, f"head:{count}:{last}".encode(), hashlib.sha256).hexdigest()


def record(db, key: bytes, actor: str, action: str, kind: str, name: str, **details) -> None:
    text = json.dumps(details, sort_keys=True, ensure_ascii=False)
    if any(_SECRET_NAME.search(k) for k in details) or _SECRET_VALUE.search(text + name):
        raise ValueError("Secrets must never be written to the activity log.")
    with transaction(db):
        last = db.execute("SELECT id, hash FROM activity ORDER BY id DESC LIMIT 1").fetchone()
        # Never number below the last known entry: if the end was cut off, the gap stays visible.
        known = get_setting(db, "activity_head", {"count": 0})["count"]
        row = {
            "id": max(last["id"] if last else 0, known) + 1, "ts": clock.now(), "actor": actor, "action": action,
            "kind": kind, "name": name, "details": text, "prev_hash": last["hash"] if last else START,
        }
        row["hash"] = _digest(key, row)
        db.execute(
            "INSERT INTO activity (id, ts, actor, action, kind, name, details, prev_hash, hash) "
            "VALUES (:id, :ts, :actor, :action, :kind, :name, :details, :prev_hash, :hash)", row,
        )
        set_setting(db, "activity_head", {"count": row["id"], "seal": _head_seal(key, row["id"], row["hash"])})


def verify(db, key: bytes) -> dict:
    """Walk the whole chain. Says where it first breaks, if it does."""
    with transaction(db):
        previous, count = START, 0
        for row in db.execute("SELECT * FROM activity ORDER BY id"):
            count += 1
            good = (
                row["id"] == count
                and row["prev_hash"] == previous
                and hmac.compare_digest(row["hash"], _digest(key, dict(row)))
            )
            if not good:
                return {"ok": False, "entries": count, "broken_at": count,
                        "message": f"The log was changed: entry {count} doesn't match its seal."}
            previous = row["hash"]
        head = get_setting(db, "activity_head")
        if head is None:
            unused = not count and not db.execute("SELECT 1 FROM users").fetchone()
            head = {"seal": _head_seal(key, 0, START) if unused else ""}
    if not hmac.compare_digest(str(head["seal"]), _head_seal(key, count, previous)):
        return {"ok": False, "entries": count, "broken_at": count + 1,
                "message": "The log was changed: entries are missing from the end."}
    return {"ok": True, "entries": count, "broken_at": None, "message": f"All {count} entries are intact."}


def entries(db, q: str = "", action: str = "", since: int = 0, limit: int = 200, before: int = 0) -> list[dict]:
    sql, args = "SELECT * FROM activity WHERE ts >= ?", [since]
    if action:
        sql += " AND action = ?"
        args.append(action)
    if before:
        sql += " AND id < ?"
        args.append(before)
    if q:
        sql += " AND (instr(lower(name), ?) OR instr(lower(kind), ?) OR instr(lower(actor), ?) OR instr(lower(action), ?))"
        args += [q.lower()] * 4
    rows = db.execute(sql + " ORDER BY id DESC LIMIT ?", [*args, limit])
    return [{**dict(row), "details": json.loads(row["details"])} for row in rows]
