"""The pages people see. Everything that changes data goes through the API."""
import json
from datetime import datetime
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request, url_for
from markupsafe import Markup

from . import activity, apidoc, auth, clock, pki
from .api import settings_view
from .auth import require
from .db import get_setting, transaction
from .errors import AppError

bp = Blueprint("pages", __name__)
ICONS = json.loads((Path(__file__).parent / "icons.json").read_text(encoding="utf-8"))
STATES = {
    "valid": ("Valid", "circle-check", "ok"), "due": ("Due", "triangle-exclamation", "warn"),
    "overdue": ("Overdue", "circle-exclamation", "bad"), "expired": ("Expired", "circle-xmark", "bad"),
    "revoked": ("Revoked", "ban", "off"),
}
ACTIONS = {
    "created": ("circle-plus", "green"), "updated": ("pencil", "blue"), "renewed": ("arrows-rotate", "blue"),
    "revoked": ("ban", "red"), "deleted": ("trash", "red"), "downloaded": ("download", "purple"),
    "refused": ("circle-xmark", "red"), "failed": ("triangle-exclamation", "red"), "probed": ("satellite-dish", "purple"),
    "signed in": ("right-to-bracket", "green"), "signed out": ("right-from-bracket", "gray"),
}


def icon(name: str, cls: str = "") -> Markup:
    width, path = ICONS[name]
    return Markup('<svg class="i {}" viewBox="0 0 {} 512" width="{}em" height="1em" aria-hidden="true"><path d="{}"/></svg>').format(
        cls, width, round(width / 512, 4), path)


def when(ts, style="day") -> str:
    if not ts:
        return "never"
    moment = datetime.fromtimestamp(ts)
    if style == "iso":
        return moment.strftime("%Y-%m-%d")
    day = f"{moment:%b} {moment.day}, {moment.year}"
    return day if style == "day" else f"{day}, {moment:%H:%M}"


def ago(ts) -> str:
    seconds = max(0, clock.now() - ts)
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = seconds // size
            return f"{count} {name}{'s' if count > 1 else ''} ago"
    return "just now"


def left(days: int, state: str = "") -> str:
    count = f"{abs(days)} day{'' if abs(days) == 1 else 's'}"
    if state == "expired":
        return f"{count} ago" if days else "today"
    return f"{count} left"


def register_helpers(app):
    app.jinja_env.globals.update(icon=icon, when=when, ago=ago, left=left, can=auth.can, STATES=STATES,
                                 ACTIONS=ACTIONS, KEY_TYPES=pki.KEY_TYPES, REASONS=pki.REASONS)

    @app.context_processor
    def common():
        from . import __version__
        bell = 0
        if g.get("user"):
            bell = sum(1 for n in current_app.core.notifications(g.db, g.user["id"]) if not n["snoozed_until"])
        return {"user": g.get("user"), "bell": bell, "csrf": auth.csrf_token, "version": __version__,
                "preview": app.config["PREVIEW"]}


def to_setup():
    return redirect(url_for("pages.setup"))


def _local(target: str) -> str:
    """Only ever send people to a page of this app after signing in."""
    good = target.startswith("/") and not target.startswith("//") and "\\" not in target and target.isprintable()
    return target if good else "/"


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    if g.db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        return redirect(url_for("pages.home"))
    error = None
    if request.method == "POST":
        username, password = request.form.get("username", ""), request.form.get("password", "")
        try:
            if password != request.form.get("repeat", ""):
                raise AppError("The two passwords are different.")
            with transaction(g.db):
                if g.db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                    raise AppError("The administrator was just created by someone else.", 409)
                user_id = auth.create_user(g.db, current_app.core, "first run", username, password, "admin")
                current_app.core.create_ca(g.db, "first run")
            return _signed_in(user_id, "/")
        except AppError as problem:
            error = problem
    return render_template("sign.html", mode="setup", error=error, min_password=auth.MIN_PASSWORD), error.status if error else 200


def _signed_in(user_id, target):
    response = redirect(target)
    auth.set_cookie(response, auth.SESSION_COOKIE, auth.start_session(user_id), auth.SESSION_SECONDS)
    response.delete_cookie(auth.VISITOR_COOKIE)
    return response


@bp.route("/login", methods=["GET", "POST"])
def login():
    target = _local(request.values.get("next") or "/")
    if g.user:
        return redirect(target)
    error = None
    if request.method == "POST":
        try:
            row = auth.attempt_login(request.form.get("username", ""), request.form.get("password", ""))
            return _signed_in(row["id"], target)
        except AppError as problem:
            error = problem
    return render_template("sign.html", mode="login", error=error, target=target), error.status if error else 200


@bp.post("/logout")
@require("viewer")
def logout():
    current_app.core.log(g.db, g.user["actor"], "signed out", "user", g.user["username"])
    auth.end_session()
    response = redirect(url_for("pages.login"))
    response.delete_cookie(auth.SESSION_COOKIE)
    return response


@bp.get("/")
@require("viewer")
def home():
    core = current_app.core
    items = core.certificates(g.db)
    ca = core.ca_info(g.db)
    return render_template(
        "dashboard.html", items=items, ca=ca, ca_state=core_state(ca), settings=public_settings(),
        wizard=auth.can("admin") and not get_setting(g.db, "onboarding_done"), max_days=pki.MAX_DAYS)


def core_state(info):
    from .core import expiry_state
    return expiry_state(info["not_before"], info["not_after"], get_setting(g.db, "renewal_threshold_days"), clock.now())


def public_settings():
    return {n: get_setting(g.db, n) for n in ("default_days", "renewal_threshold_days", "auto_renew_enabled",
                                              "default_auto_renew", "default_key_type", "contact_email")}


def inventory_counts(items):
    current = [i for i in items if not i["superseded"]]
    count = lambda test: sum(1 for i in current if test(i))
    return {
        "total": len(current), "managed": count(lambda i: i["source"] == "issued"),
        "discovered": count(lambda i: i["source"] == "probed"),
        **{s: count(lambda i, s=s: i["state"] == s) for s in ("expired", "overdue", "due", "valid", "revoked")},
        **{s: count(lambda i, s=s: i["strength"] == s) for s in ("weak", "acceptable", "modern")},
        "quantum": count(lambda i: i["quantum_vulnerable"]),
    }


@bp.get("/inventory")
@require("viewer")
def inventory():
    items = current_app.core.inventory(g.db)
    ca = current_app.core.ca_info(g.db)
    return render_template("inventory.html", items=items, counts=inventory_counts(items), ca=ca,
                           endpoints=current_app.core.endpoints(g.db), settings=public_settings())


@bp.get("/inventory/report")
@require("viewer")
def report():
    items = [i for i in current_app.core.inventory(g.db) if not i["superseded"]]
    return render_template("report.html", items=items, counts=inventory_counts(items), now=clock.now())


@bp.get("/activity")
@require("viewer")
def activity_page():
    return render_template("activity.html", entries=activity.entries(g.db, limit=500),
                           total=g.db.execute("SELECT count(*) FROM activity").fetchone()[0], now=clock.now())


@bp.get("/notifications")
@require("viewer")
def notifications():
    notes = current_app.core.notifications(g.db, g.user["id"])
    return render_template("notifications.html", active=[n for n in notes if not n["snoozed_until"]],
                           snoozed=[n for n in notes if n["snoozed_until"]], settings=public_settings())


@bp.get("/settings")
@require("viewer")
def settings():
    core, admin = current_app.core, auth.can("admin")
    return render_template(
        "settings.html", s=settings_view(g.db) if admin else public_settings(), admin=admin,
        users=auth.users(g.db) if admin else [], keys=auth.api_keys(g.db) if admin else [], ca=core.ca_info(g.db),
        endpoints=core.endpoints(g.db), key_source=core.vault.source, data_dir=str(core.data_dir) if admin else "",
        certificate_count=g.db.execute("SELECT count(*) FROM certificates").fetchone()[0],
        max_days=pki.MAX_DAYS, api_address=request.host_url + "api")


@bp.get("/help")
@require("viewer")
def help_page():
    return render_template("help.html", settings=public_settings())


@bp.get("/redoc")
@require("viewer")
def api_docs():
    return render_template("redoc.html", groups=apidoc.GROUPS, sample=apidoc.pretty, explain=apidoc.explain)


@bp.get("/health")
def health():
    try:
        g.db.execute("SELECT count(*) FROM settings").fetchone()
    except Exception:
        return jsonify(status="error"), 503
    return jsonify(status="ok")
