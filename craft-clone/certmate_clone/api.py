"""The REST API. The pages use it too, so both follow the same rules."""
import csv
import io
import json

from flask import Blueprint, Response, current_app, g, jsonify, request

from . import activity, auth, backup, clock, pki, webhook
from .auth import require
from .core import whole_number
from .db import DEFAULTS, get_setting, set_setting, transaction
from .errors import AppError

bp = Blueprint("api", __name__, url_prefix="/api")


def body() -> dict:
    data = request.get_json(silent=True)
    if data is None and not request.get_data():
        data = {}
    if not isinstance(data, dict):
        raise AppError("Send a JSON object.")
    return data


def core():
    return current_app.core


def attachment(name: str, data, mime: str) -> Response:
    return Response(data, mimetype=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---- certificates ----

@bp.get("/certificates")
@require("viewer")
def list_certificates():
    items = core().certificates(g.db, *(request.args.get(k, "") for k in ("q", "status", "usage")))
    return jsonify(certificates=items, total=len(items))


@bp.post("/certificates")
@require("operator")
def create_certificate():
    return jsonify(core().create(g.db, g.user["actor"], body())), 201


@bp.get("/certificates/<cert_id>")
@require("viewer")
def show_certificate(cert_id):
    return jsonify(core().get(g.db, cert_id))


@bp.patch("/certificates/<cert_id>")
@require("operator")
def update_certificate(cert_id):
    return jsonify(core().update(g.db, g.user["actor"], cert_id, body()))


@bp.delete("/certificates/<cert_id>")
@require("operator")
def delete_certificate(cert_id):
    core().delete(g.db, g.user["actor"], cert_id)
    return "", 204


@bp.post("/certificates/<cert_id>/renew")
@require("operator")
def renew_certificate(cert_id):
    return jsonify(core().renew(g.db, g.user["actor"], cert_id))


@bp.post("/certificates/<cert_id>/revoke")
@require("operator")
def revoke_certificate(cert_id):
    return jsonify(core().revoke(g.db, g.user["actor"], cert_id, body().get("reason", "unspecified")))


@bp.get("/certificates/<cert_id>/download/<any(cert, chain, fullchain):part>")
@require("viewer")
def download_certificate(cert_id, part):
    return attachment(*core().download(g.db, g.user["actor"], cert_id, part), "application/x-pem-file")


@bp.route("/certificates/<cert_id>/download/key", methods=["GET", "POST"])
@require("operator")
def download_key(cert_id):
    # In the browser this is a POST with a CSRF token, so no link elsewhere can trigger it.
    if request.method != "POST" and g.via != "key":
        raise AppError("Use POST to download a private key from a browser session.", 405, "use_post")
    return attachment(*core().download(g.db, g.user["actor"], cert_id, "key"), "application/x-pem-file")


@bp.post("/certificates/check")
@require("operator")
def check_deployment():
    ids = body().get("ids")
    if ids is None:
        ids = [c["id"] for c in core().certificates(g.db)]
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise AppError("ids must be a list.")
    return jsonify(certificates=core().check_deployment(g.db, ids))


@bp.post("/renewals/run")
@require("operator")
def run_renewals():
    return jsonify(core().run_renewals(g.db, g.user["actor"]))


# ---- certificate authority ----

@bp.get("/ca")
@require("viewer")
def show_ca():
    return jsonify(core().ca_info(g.db))


@bp.get("/ca/certificate")
@require("viewer")
def download_ca():
    return attachment("certmate-clone-ca.pem", core().ca_info(g.db)["pem"], "application/x-pem-file")


@bp.get("/ca/crl")
@require("viewer")
def download_crl():
    return attachment("certmate-clone.crl.pem", core().crl(g.db), "application/x-pem-file")


# ---- inventory ----

INVENTORY_FIELDS = ("subject", "sans", "issuer", "status", "days_left", "not_before", "not_after", "key", "strength",
                    "quantum_vulnerable", "source", "superseded", "endpoints", "serial", "fingerprint")


@bp.get("/inventory")
@require("viewer")
def show_inventory():
    return jsonify(certificates=core().inventory(g.db), endpoints=core().endpoints(g.db))


@bp.get("/inventory/export.<any(csv, json):kind>")
@require("viewer")
def export_inventory(kind):
    rows = [{k: item[k] for k in INVENTORY_FIELDS} for item in core().inventory(g.db)]
    if kind == "json":
        return attachment("inventory.json", json.dumps(rows, indent=2), "application/json")
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(INVENTORY_FIELDS)
    for row in rows:
        cells = [" ".join(v) if isinstance(v, list) else str(v) for v in row.values()]
        # Names come from other people's servers: keep a spreadsheet from running them as formulas.
        writer.writerow(["'" + c if c[:1] in ("=", "+", "@", "\t", "\r") or (c[:1] == "-" and not c[1:].isdigit()) else c for c in cells])
    return attachment("inventory.csv", out.getvalue(), "text/csv")


@bp.post("/inventory/probe")
@require("operator")
def probe_endpoint():
    data = body()
    return jsonify(core().probe_endpoint(g.db, g.user["actor"], data.get("host"), data.get("port", 443)))


@bp.post("/inventory/scan")
@require("operator")
def rescan():
    return jsonify(endpoints=core().rescan(g.db, g.user["actor"]))


@bp.delete("/inventory/endpoints/<int:endpoint_id>")
@require("operator")
def remove_endpoint(endpoint_id):
    core().remove_endpoint(g.db, g.user["actor"], endpoint_id)
    return "", 204


# ---- activity and notifications ----

@bp.get("/activity")
@require("viewer")
def list_activity():
    args = request.args
    limit = whole_number(args.get("limit", 200), 1, 1000, "limit")
    since = whole_number(args.get("since", 0), 0, 2**40, "since")
    before = whole_number(args.get("before", 0), 0, 2**60, "before")
    return jsonify(entries=activity.entries(g.db, args.get("q", ""), args.get("action", ""), since, limit, before))


@bp.get("/activity/verify")
@require("viewer")
def verify_activity():
    return jsonify(activity.verify(g.db, core().log_key))


@bp.get("/notifications")
@require("viewer")
def list_notifications():
    return jsonify(notifications=core().notifications(g.db, g.user["id"]))


@bp.post("/notifications/<note_id>/snooze")
@require("viewer")
def snooze(note_id):
    # Only hides the notice from the person who asks, so every role may do it.
    core().snooze(g.db, g.user["id"], note_id, body().get("days", 7))
    return jsonify(notifications=core().notifications(g.db, g.user["id"]))


# ---- settings ----

SETTING_NAMES = tuple(DEFAULTS)


def settings_view(db) -> dict:
    url = webhook.saved_url(db, core().vault)
    return {**{n: get_setting(db, n) for n in SETTING_NAMES}, "webhook_set": bool(url), "webhook_host": webhook.host_of(url)}


@bp.get("/settings")
@require("admin")
def show_settings():
    return jsonify(settings_view(g.db))


@bp.patch("/settings")
@require("admin")
def change_settings():
    data, clean = body(), {}
    for name, value in data.items():
        if name == "default_days":
            clean[name] = whole_number(value, 1, pki.MAX_DAYS, "The default validity")
        elif name == "renewal_threshold_days":
            clean[name] = whole_number(value, 1, 365, "The renewal threshold")
        elif name in ("auto_renew_enabled", "default_auto_renew", "onboarding_done"):
            if not isinstance(value, bool):
                raise AppError(f"{name} must be true or false.")
            clean[name] = value
        elif name == "default_key_type":
            if value not in pki.KEY_TYPES:
                raise AppError("Choose one of these key types: " + ", ".join(pki.KEY_TYPES) + ".")
            clean[name] = value
        elif name == "contact_email":
            value = str(value or "").strip()
            local, _, domain = value.partition("@")
            if value and (not local or not domain or len(value) > 200 or any(c.isspace() for c in value)):
                raise AppError("That doesn't look like an e-mail address.")
            clean[name] = value
        elif name == "webhook_url":
            clean[name] = webhook.check_url(str(value)) if value else ""
        else:
            raise AppError(f"Unknown setting: {name[:60]}.")
    with transaction(g.db):
        changed = {}
        for name, value in clean.items():
            if name == "webhook_url":
                sealed = core().vault.seal(value.encode(), "webhook").hex() if value else ""
                set_setting(g.db, "webhook_url_sealed", sealed)
                core().log(g.db, g.user["actor"], "updated", "settings", "webhook", host=webhook.host_of(value) or "removed")
            elif get_setting(g.db, name) != value:
                set_setting(g.db, name, value)
                changed[name] = value
        if changed:
            core().log(g.db, g.user["actor"], "updated", "settings", ", ".join(changed), **changed)
    return jsonify(settings_view(g.db))


@bp.post("/settings/webhook/test")
@require("admin")
def test_webhook():
    url = webhook.saved_url(g.db, core().vault)
    if not url:
        raise AppError("Save a webhook address first.", 409, "no_webhook")
    webhook.post(url, "test", {"message": "Test from CertMate Clone"})
    return jsonify(delivered=True)


@bp.post("/backup")
@require("admin")
def make_backup():
    data = backup.create(core(), g.db, body().get("passphrase"))
    core().log(g.db, g.user["actor"], "downloaded", "backup", "encrypted backup", size=len(data))
    name = f"certmate-clone-{clock.now()}.cmbackup"
    return attachment(name, data, "application/octet-stream")


# ---- users and API keys ----

@bp.get("/users")
@require("admin")
def list_users():
    return jsonify(users=auth.users(g.db))


@bp.post("/users")
@require("admin")
def add_user():
    data = body()
    auth.create_user(g.db, core(), g.user["actor"], data.get("username"), data.get("password"), data.get("role", "viewer"))
    return jsonify(users=auth.users(g.db)), 201


@bp.patch("/users/<int:user_id>")
@require("admin")
def edit_user(user_id):
    auth.change_user(g.db, core(), g.user["actor"], user_id, body(), request.cookies.get(auth.SESSION_COOKIE))
    return jsonify(users=auth.users(g.db))


@bp.delete("/users/<int:user_id>")
@require("admin")
def remove_user(user_id):
    auth.delete_user(g.db, core(), g.user["actor"], user_id)
    return "", 204


@bp.post("/account/password")
@require("viewer")
def change_own_password():
    if g.via != "session":
        raise AppError("Sign in to change your password.", 403, "forbidden")
    data = body()
    row = g.db.execute("SELECT password_hash FROM users WHERE id = ?", (g.user["id"],)).fetchone()
    if not auth.check_password_hash(row["password_hash"], str(data.get("current") or "")):
        raise AppError("The current password is wrong.", 403, "wrong_password")
    auth.change_user(g.db, core(), g.user["actor"], g.user["id"], {"password": data.get("new")},
                     request.cookies.get(auth.SESSION_COOKIE))
    return "", 204


@bp.get("/keys")
@require("admin")
def list_keys():
    return jsonify(keys=auth.api_keys(g.db))


@bp.post("/keys")
@require("admin")
def add_key():
    data = body()
    made = auth.create_api_key(g.db, core(), g.user["actor"], g.user["id"], data.get("name"), data.get("role", "viewer"), data.get("days"))
    return jsonify(made), 201


@bp.delete("/keys/<int:key_id>")
@require("admin")
def remove_key(key_id):
    auth.delete_api_key(g.db, core(), g.user["actor"], key_id)
    return "", 204


@bp.get("/openapi.json")
@require("viewer")
def openapi():
    from .apidoc import spec
    return jsonify(spec())
