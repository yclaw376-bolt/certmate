"""Accounts, sessions, API keys, roles, CSRF and the login limit."""
import hashlib
import hmac
import re
import secrets
from functools import wraps

from flask import current_app, g, redirect, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from . import clock
from .db import transaction
from .errors import AppError

ROLES = {"viewer": 1, "operator": 2, "admin": 3}
SESSION_COOKIE = "cm_session"
VISITOR_COOKIE = "cm_visitor"
SESSION_SECONDS = 12 * 3600
WINDOW = 15 * 60
MAX_PER_NAME, MAX_PER_ADDRESS = 5, 20
MIN_PASSWORD = 10
_NOBODY = generate_password_hash(secrets.token_hex(16))


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---- who is asking ----

def identify():
    """Fill g.user from a bearer API key (only under /api) or the session cookie."""
    g.user, g.via = None, None
    header = request.headers.get("Authorization", "")
    if request.path.startswith("/api/") and header:
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer":
            raise AppError("Use a bearer API key.", 401, "unauthorized")
        row = g.db.execute(
            "SELECT k.id, k.name, k.role AS key_role, k.expires_at, u.id AS user_id, u.username, u.role AS user_role "
            "FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.token_hash = ?", (_hash(token.strip()),)).fetchone()
        if not row or (row["expires_at"] and row["expires_at"] <= clock.now()):
            raise AppError("This API key isn't valid.", 401, "unauthorized")
        g.db.execute("UPDATE api_keys SET last_used = ? WHERE id = ?", (clock.now(), row["id"]))
        role = min(row["key_role"], row["user_role"], key=ROLES.get)
        g.user = {"id": row["user_id"], "username": row["username"], "role": role, "actor": f"{row['username']} (key {row['name']})"}
        g.via = "key"
        return
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        row = g.db.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?",
            (_hash(token), clock.now())).fetchone()
        if row:
            g.user = {"id": row["id"], "username": row["username"], "role": row["role"], "actor": row["username"]}
            g.via = "session"


def can(role: str) -> bool:
    return bool(g.get("user")) and ROLES[g.user["role"]] >= ROLES[role]


def require(role: str):
    """Every page and API route says which role it needs, and the server checks it here."""
    def wrap(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            if not g.user:
                if request.path.startswith("/api/"):
                    raise AppError("Sign in, or send an API key.", 401, "unauthorized")
                return redirect(url_for("pages.login", next=request.full_path.rstrip("?") if request.method == "GET" else None))
            if not can(role):
                raise AppError(f"This needs the {role} role.", 403, "forbidden")
            return view(*args, **kwargs)
        guarded.required_role = role
        return guarded
    return wrap


# ---- CSRF ----

def csrf_token() -> str:
    """Bound to the session cookie, or to a throwaway visitor cookie before signing in."""
    if g.get("via") == "session":
        anchor = request.cookies[SESSION_COOKIE]
    else:
        anchor = request.cookies.get(VISITOR_COOKIE) or g.get("new_visitor")
        if not anchor:
            anchor = g.new_visitor = secrets.token_urlsafe(32)
    return hmac.new(current_app.core.vault.derive("csrf"), anchor.encode(), hashlib.sha256).hexdigest()


def check_csrf():
    if request.method in ("GET", "HEAD", "OPTIONS") or g.via == "key":
        return
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    if not hmac.compare_digest(sent.encode(), csrf_token().encode()):
        raise AppError("This page is out of date. Reload it and try again.", 403, "csrf")


def set_cookie(response, name, value, max_age=None):
    secure = current_app.config["COOKIE_SECURE"] or request.is_secure
    response.set_cookie(name, value, max_age=max_age, httponly=True, samesite="Lax", secure=secure, path="/")


# ---- signing in and out ----

def attempt_login(username: str, password: str) -> dict:
    db, now, ip = g.db, clock.now(), request.remote_addr or "?"
    username = username.strip()[:64]
    with transaction(db):
        db.execute("DELETE FROM login_attempts WHERE ts <= ?", (now - WINDOW,))
        by_name = db.execute("SELECT count(*) FROM login_attempts WHERE ip = ? AND username = ?", (ip, username.lower())).fetchone()[0]
        by_address = db.execute("SELECT count(*) FROM login_attempts WHERE ip = ?", (ip,)).fetchone()[0]
        blocked = by_name >= MAX_PER_NAME or by_address >= MAX_PER_ADDRESS
        if not blocked:  # counted before the password is checked, so parallel guesses don't slip through
            attempt = db.execute("INSERT INTO login_attempts (ts, ip, username) VALUES (?,?,?)", (now, ip, username.lower())).lastrowid
    if blocked:
        raise AppError("Too many attempts. Wait 15 minutes and try again.", 429, "rate_limited")
    row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not check_password_hash(row["password_hash"] if row else _NOBODY, password) or not row:
        # The typed name isn't logged: people sometimes type their password there.
        current_app.core.log(db, "anonymous", "refused", "sign-in", row["username"] if row else "unknown user", address=ip)
        raise AppError("Wrong username or password.", 401, "unauthorized")
    with transaction(db):
        db.execute("DELETE FROM login_attempts WHERE id = ? OR (ip = ? AND username = ?)", (attempt, ip, username.lower()))
        current_app.core.log(db, row["username"], "signed in", "user", row["username"], address=ip)
    return dict(row)


def start_session(user_id: int) -> str:
    token, now = secrets.token_urlsafe(32), clock.now()
    g.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    g.db.execute("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)",
                 (_hash(token), user_id, now, now + SESSION_SECONDS))
    g.db.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, user_id))
    return token


def end_session():
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        g.db.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash(token),))


# ---- accounts ----

def check_password_rules(password):
    if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= 256:
        raise AppError(f"The password needs at least {MIN_PASSWORD} characters.")
    return password


def check_username(username):
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9._@-]{2,64}", username.strip()):
        raise AppError("The username needs 2 to 64 letters, digits, dots, dashes or underscores.")
    return username.strip()


def check_role(role):
    if role not in ROLES:
        raise AppError("The role must be viewer, operator or admin.")
    return role


def create_user(db, core, actor, username, password, role) -> int:
    username, role = check_username(username), check_role(role)
    hashed = generate_password_hash(check_password_rules(password))
    with transaction(db):
        if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise AppError("That username is taken.", 409, "conflict")
        user_id = db.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                             (username, hashed, role, clock.now())).lastrowid
        core.log(db, actor, "created", "user", username, role=role)
    return user_id


def _user(db, user_id):
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise AppError("That user doesn't exist.", 404, "not_found")
    return row


def _keep_one_admin(db, row):
    if row["role"] == "admin" and db.execute("SELECT count(*) FROM users WHERE role = 'admin'").fetchone()[0] < 2:
        raise AppError("There must be at least one administrator.", 409, "last_admin")


def change_user(db, core, actor, user_id, data, keep_session=None):
    if not isinstance(data, dict) or not data or set(data) - {"role", "password"}:
        raise AppError("Only the role and password can be changed.")
    hashed = generate_password_hash(check_password_rules(data["password"])) if "password" in data else None
    with transaction(db):
        row = _user(db, user_id)
        if "role" in data and check_role(data["role"]) != row["role"]:
            _keep_one_admin(db, row)
            db.execute("UPDATE users SET role = ? WHERE id = ?", (data["role"], user_id))
            core.log(db, actor, "updated", "user", row["username"], role=data["role"])
        if hashed:
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hashed, user_id))
            db.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                       (user_id, _hash(keep_session) if keep_session else ""))
            core.log(db, actor, "updated", "user", row["username"], sign_in_changed=True)


def delete_user(db, core, actor, user_id):
    with transaction(db):
        row = _user(db, user_id)
        _keep_one_admin(db, row)
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        core.log(db, actor, "deleted", "user", row["username"])


def users(db):
    return [dict(r) for r in db.execute("SELECT id, username, role, created_at, last_login FROM users ORDER BY username")]


# ---- API keys ----

def create_api_key(db, core, actor, user_id, name, role, days=None) -> dict:
    from .core import whole_number
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 60 or "cmc_" in name:
        raise AppError("Give the API key a name of up to 60 characters.")
    check_role(role)
    expires = clock.now() + whole_number(days, 1, 3650, "The number of days") * 86400 if days else None
    token = "cmc_" + secrets.token_urlsafe(32)
    with transaction(db):
        key_id = db.execute(
            "INSERT INTO api_keys (name, prefix, token_hash, role, user_id, created_at, expires_at) VALUES (?,?,?,?,?,?,?)",
            (name.strip(), token[:8], _hash(token), role, user_id, clock.now(), expires)).lastrowid
        core.log(db, actor, "created", "API key", name.strip(), role=role)
    return {"id": key_id, "name": name.strip(), "role": role, "expires_at": expires, "token": token}


def api_keys(db):
    return [dict(r) for r in db.execute(
        "SELECT k.id, k.name, k.prefix, k.role, k.created_at, k.expires_at, k.last_used, u.username AS owner "
        "FROM api_keys k JOIN users u ON u.id = k.user_id ORDER BY k.name")]


def delete_api_key(db, core, actor, key_id):
    with transaction(db):
        row = db.execute("SELECT name FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            raise AppError("That API key doesn't exist.", 404, "not_found")
        db.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        core.log(db, actor, "deleted", "API key", row["name"])
