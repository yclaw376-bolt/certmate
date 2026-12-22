"""Inventory and probing, the activity log, notifications, settings, webhook, backup, storage and /health."""
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
from contextlib import contextmanager

import pytest

from certmate_clone import HOME, activity, apidoc, backup, create_app, vault
from certmate_clone.errors import AppError
from conftest import DAY, PASSWORD, Person
from test_certificates import aged


@contextmanager
def tls_server(tmp_path, fullchain, key):
    """A small TLS server on this machine that shows the given certificate."""
    (tmp_path / "chain.pem").write_bytes(fullchain)
    (tmp_path / "key.pem").write_bytes(key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "chain.pem", tmp_path / "key.pem")
    listener = socket.create_server(("127.0.0.1", 0))

    def answer():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(connection, server_side=True) as tls:
                    tls.recv(1)
            except OSError:
                pass

    threading.Thread(target=answer, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


def files(person, made):
    return (person.get(f"/api/certificates/{made['id']}/download/fullchain").data,
            person.post(f"/api/certificates/{made['id']}/download/key").data)


@pytest.fixture
def elsewhere(tmp_path):
    """A certificate from somebody else's CA."""
    other = Person(create_app(DATA_DIR=tmp_path / "other", MASTER_KEY=None, KEY_FILE=None)).setup()
    return files(other, other.certificate("found.example", sans=["127.0.0.1"], key_type="ecdsa-p384"))


# ---- inventory ----

def test_probing_adds_a_found_certificate(admin, tmp_path, elsewhere):
    admin.certificate("mine.example")
    with tls_server(tmp_path, *elsewhere) as port:
        found = admin.post("/api/inventory/probe", {"host": "127.0.0.1", "port": port}).get_json()
        assert found["error"] is None
        assert len(admin.post("/api/inventory/scan").get_json()["endpoints"]) == 1
    listed = {c["subject"]: c for c in admin.get("/api/inventory").get_json()["certificates"]}
    assert listed["mine.example"]["source"] == "issued" and listed["found.example"]["source"] == "probed"
    assert listed["found.example"]["endpoints"] == [f"127.0.0.1:{port}"] and listed["found.example"]["strength"] == "modern"
    assert "found.example" in admin.get("/inventory").text and "found.example" in admin.get("/inventory/report").text
    assert admin.call("DELETE", f"/api/inventory/endpoints/{found['id']}").status_code == 204
    assert [c["subject"] for c in admin.get("/api/inventory").get_json()["certificates"]] == ["mine.example"]


def test_probing_recognises_our_own_certificate(admin, app, db, tmp_path):
    made = admin.certificate("127.0.0.1")
    with tls_server(tmp_path, *files(admin, made)) as port:
        admin.post("/api/inventory/probe", {"host": "127.0.0.1", "port": port})
        app.core.deploy_port = port
        checked = admin.post("/api/certificates/check", {}).get_json()["certificates"][0]
        assert checked["deploy_tls"] == "match"
        admin.post(f"/api/certificates/{made['id']}/renew")
        assert admin.post("/api/certificates/check", {}).get_json()["certificates"][0]["deploy_tls"] == "mismatch"
    listed = admin.get("/api/inventory").get_json()["certificates"]
    assert [(c["source"], c["superseded"], len(c["endpoints"])) for c in listed] == [("issued", False, 0), ("issued", True, 1)]


def test_a_failed_probe_says_why(admin):
    with socket.create_server(("127.0.0.1", 0)) as busy:
        free = busy.getsockname()[1]
    answer = admin.post("/api/inventory/probe", {"host": "127.0.0.1", "port": free}).get_json()
    assert answer["error"] and answer["fingerprint"] is None
    for bad in ({"host": "", "port": 443}, {"host": "a b", "port": 443}, {"host": "*.example.com", "port": 443}, {"host": "127.0.0.1", "port": 0}, {"host": "127.0.0.1", "port": "x"}):
        assert admin.post("/api/inventory/probe", bad).status_code == 400


def test_inventory_exports(admin):
    admin.certificate("mine.example")
    assert admin.get("/api/inventory/export.json").get_json()[0]["subject"] == "mine.example"
    text = admin.get("/api/inventory/export.csv").text
    assert text.startswith("subject,") and "mine.example" in text


def test_csv_export_defuses_formulas(admin):
    admin.certificate("=cmd()", usage="client")
    assert "\n'=cmd()," in admin.get("/api/inventory/export.csv").text.replace("\r", "")


# ---- activity ----

def test_activity_is_recorded_and_verifies(admin):
    made = admin.certificate()
    admin.post(f"/api/certificates/{made['id']}/renew")
    actions = [(e["action"], e["kind"]) for e in admin.get("/api/activity").get_json()["entries"]]
    assert actions[:2] == [("renewed", "certificate"), ("created", "certificate")]
    result = admin.get("/api/activity/verify").get_json()
    assert result["ok"] and result["entries"] == len(actions)
    assert "Renewed" in admin.get("/activity").text


def test_activity_is_append_only(admin, db):
    for sql in ("UPDATE activity SET actor = 'x'", "DELETE FROM activity"):
        with pytest.raises(Exception, match="append-only"):
            db.execute(sql)


@pytest.mark.parametrize("tamper, at", [
    ("UPDATE activity SET actor = 'somebody' WHERE id = 2", 2), ("UPDATE activity SET details = '{}' WHERE id = 3", 3),
    ("UPDATE activity SET ts = ts - 60 WHERE id = 1", 1), ("DELETE FROM activity WHERE id = 2", 2), ("DELETE FROM activity WHERE id >= 4", 4), ("DELETE FROM activity", 1)])
def test_tampering_is_found(admin, db, tamper, at):
    for i in range(3):
        admin.certificate(f"n{i}.example")
    assert admin.get("/api/activity/verify").get_json()["ok"]
    db.execute("DROP TRIGGER activity_no_update")
    db.execute("DROP TRIGGER activity_no_delete")
    db.execute(tamper)
    result = admin.get("/api/activity/verify").get_json()
    assert not result["ok"] and result["broken_at"] == at
    admin.certificate("later.example")
    assert not admin.get("/api/activity/verify").get_json()["ok"], "new entries must not hide the gap"


def test_a_forged_entry_is_found(admin, db):
    """Whoever can write to the database still doesn't have the key for the seals."""
    import hashlib
    last = db.execute("SELECT * FROM activity ORDER BY id DESC LIMIT 1").fetchone()
    db.execute("INSERT INTO activity VALUES (?,?,?,?,?,?,?,?,?)", (last["id"] + 1, last["ts"], "x", "created", "user", "x", "{}", last["hash"], hashlib.sha256(b"x").hexdigest()))
    assert not admin.get("/api/activity/verify").get_json()["ok"]


def test_secrets_never_reach_the_log(people, db):
    admin = people["admin"]
    made = admin.certificate()
    key = admin.post(f"/api/certificates/{made['id']}/download/key").text
    token = admin.post("/api/keys", {"name": "k", "role": "viewer"}).get_json()["token"]
    admin.call("PATCH", "/api/settings", {"webhook_url": "https://hooks.example/secret-path-123"})
    admin.post("/api/backup", {"passphrase": "a very long passphrase"})
    admin.post("/api/users", {"username": "sam", "password": "sams own password"})
    Person(admin.app).login("my-password-typed-as-name", "sams own password")
    text = "\n".join(str(tuple(r)) for r in db.execute("SELECT * FROM activity"))
    for secret in (PASSWORD, token, "secret-path-123", "a very long passphrase", "sams own password", "my-password-typed-as-name", "PRIVATE KEY", key.splitlines()[1]):
        assert secret not in text
    for bad in ({"password": "x"}, {"note": "-----BEGIN PRIVATE KEY-----"}, {"note": token}):
        with pytest.raises(ValueError):
            activity.record(db, b"k", "a", "b", "c", "d", **bad)


# ---- notifications ----

def test_notifications_and_snooze(people, app, db, now):
    admin, viewer = people["admin"], people["viewer"]
    made = aged(app, db, "due.example", 20)
    aged(app, db, "gone.example", -1)
    aged(app, db, "fine.example", 80)
    revoked = aged(app, db, "revoked.example", 3)
    app.core.revoke(db, "test", revoked["id"])
    notes = admin.get("/api/notifications").get_json()["notifications"]
    assert [n["name"] for n in notes] == ["gone.example", "due.example"]
    assert '<b>2</b></a>' in admin.get("/notifications").text
    note = notes[1]["id"]
    assert admin.post(f"/api/notifications/{note}/snooze", {"days": 1}).status_code == 200
    assert '<b>1</b></a>' in admin.get("/notifications").text and "Snoozed" in admin.get("/notifications").text
    assert '<b>2</b></a>' in viewer.get("/notifications").text, "snoozing is personal"
    assert admin.post(f"/api/notifications/{note}/snooze", {"days": 91}).status_code == 400
    assert admin.post("/api/notifications/nothing/snooze", {"days": 1}).status_code == 404
    now.move(days=1.1)
    admin.login("admin")
    assert all(not n["snoozed_until"] for n in admin.get("/api/notifications").get_json()["notifications"])
    admin.post(f"/api/certificates/{made['id']}/renew")
    assert [n["name"] for n in admin.get("/api/notifications").get_json()["notifications"]] == ["gone.example"]


# ---- settings, webhook ----

def test_settings(admin):
    changed = admin.call("PATCH", "/api/settings", {"default_days": 45, "default_key_type": "ecdsa-p384", "default_auto_renew": False, "contact_email": "help@example.com"}).get_json()
    assert changed["default_days"] == 45
    made = admin.post("/api/certificates", {"common_name": "a.example"}).get_json()
    assert (made["days"], made["key_type"], made["auto_renew"]) == (45, "ecdsa-p384", False)
    assert "help@example.com" in admin.get("/help").text
    for bad in ({"default_days": 0}, {"renewal_threshold_days": "many"}, {"default_key_type": "dsa"}, {"auto_renew_enabled": 1}, {"contact_email": "x"}, {"webhook_url": "ftp://x"}, {"secret": 1}):
        assert admin.call("PATCH", "/api/settings", bad).status_code == 400
    assert admin.get("/api/settings").get_json()["default_days"] == 45


def test_the_welcome_guide_can_be_finished(admin):
    assert 'id="wizard"' in admin.get("/").text
    admin.call("PATCH", "/api/settings", {"onboarding_done": True})
    assert 'id="wizard"' not in admin.get("/").text


@pytest.fixture
def receiver():
    got = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(500 if self.path == "/broken" else 204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", got
    server.shutdown()
    server.server_close()


def test_webhook(admin, app, db, receiver):
    url, got = receiver
    assert admin.post("/api/settings/webhook/test").status_code == 409
    shown = admin.call("PATCH", "/api/settings", {"webhook_url": url + "/hook"}).get_json()
    assert shown["webhook_set"] and url not in json.dumps(shown)
    assert "/hook" not in "".join(r["value"] for r in db.execute("SELECT value FROM settings")), "the address is stored encrypted"
    assert admin.post("/api/settings/webhook/test").get_json() == {"delivered": True}
    aged(app, db, "due.example", 20, auto_renew=False)
    app.core.run_renewals(db)
    app.core.run_renewals(db)
    assert [g["event"] for g in got] == ["test", "certificate.created", "certificate.expiring"]
    admin.call("PATCH", "/api/settings", {"webhook_url": url + "/broken"})
    assert admin.post("/api/settings/webhook/test").status_code == 502
    assert admin.certificate("still.works"), "a broken webhook never stops a certificate"


# ---- storage, backup ----

def test_keys_on_disk_are_encrypted_and_owner_only(admin, app):
    admin.certificate()
    stored = list((app.core.data_dir / "keys").iterdir())
    assert len(stored) == 2, "the CA key and one certificate key"
    for path in stored + [app.core.db_path]:
        assert b"PRIVATE KEY" not in path.read_bytes()
    assert vault.is_owner_only(app.core.data_dir / "master.key")


def test_an_open_key_file_is_closed_again(tmp_path, capsys):
    vault.Vault.open(tmp_path)
    path = tmp_path / "master.key"
    if sys.platform == "win32":
        subprocess.run([os.path.join(os.environ["SystemRoot"], "System32", "icacls.exe"), str(path), "/grant", "*S-1-1-0:R"], check=True, capture_output=True)
    else:
        path.chmod(0o644)
    assert not vault.is_owner_only(path)
    vault.Vault.open(tmp_path)
    assert vault.is_owner_only(path) and "limited to its owner" in capsys.readouterr().err


def test_master_key_from_the_environment(tmp_path):
    key = vault.encode_master_key(b"k" * 32)
    options = {"DATA_DIR": tmp_path / "d", "KEY_FILE": None}
    Person(create_app(MASTER_KEY=key, **options)).setup().certificate()
    assert not (tmp_path / "d" / "master.key").exists()
    create_app(MASTER_KEY=key, **options)
    with pytest.raises(vault.VaultError, match="not the master key"):
        create_app(MASTER_KEY=vault.encode_master_key(b"x" * 32), **options)
    with pytest.raises(vault.VaultError, match="missing"):
        create_app(MASTER_KEY=None, **options)
    with pytest.raises(vault.VaultError, match="32 random bytes"):
        create_app(MASTER_KEY="too short", **options)


def test_backup_and_restore(admin, app, tmp_path):
    made = admin.certificate()
    key = admin.post(f"/api/certificates/{made['id']}/download/key").data
    assert admin.post("/api/backup", {"passphrase": "short"}).status_code == 400
    blob = admin.post("/api/backup", {"passphrase": "a very long passphrase"}).data
    for secret in (b"www.example.com", b"PRIVATE KEY", (app.core.data_dir / "master.key").read_bytes(), b"SQLite"):
        assert secret not in blob
    with pytest.raises(AppError, match="Wrong passphrase"):
        backup.read(blob, "another passphrase")
    with pytest.raises(AppError, match="Wrong passphrase"):
        backup.read(blob[:-1] + bytes([blob[-1] ^ 1]), "a very long passphrase")
    target = tmp_path / "restored"
    backup.restore(blob, "a very long passphrase", target)
    copy = Person(create_app(DATA_DIR=target, MASTER_KEY=None, KEY_FILE=None))
    assert copy.login("admin").status_code == 302
    assert copy.post(f"/api/certificates/{made['id']}/download/key").data == key
    assert copy.get("/api/activity/verify").get_json()["ok"]
    with pytest.raises(AppError, match="already holds data"):
        backup.restore(blob, "a very long passphrase", target)


# ---- pages, health, documentation ----

def test_health_needs_no_sign_in(fresh):
    answer = fresh.test_client().get("/health")
    assert answer.status_code == 200 and answer.get_json() == {"status": "ok"}


@pytest.mark.parametrize("path", ["/", "/inventory", "/activity", "/notifications", "/settings", "/help", "/redoc", "/inventory/report"])
def test_pages_work_for_every_role_and_load_nothing_from_outside(people, path):
    people["admin"].certificate()
    for person in people.values():
        page = person.get(path)
        assert page.status_code == 200
        assert "script-src 'self'" in page.headers["Content-Security-Policy"]
        for address in re.findall(r'(?:src|href)="([^"]+)"', page.text):
            assert address[0] in "/#", address
        assert " style=" not in page.text and " onclick=" not in page.text
    assert people["admin"].http.application.test_client().get(path).headers["Location"].startswith("/login")


def test_styles_and_scripts_load_nothing_from_outside():
    for path in (HOME / "certmate_clone" / "static").rglob("*"):
        if path.suffix in (".css", ".js"):
            assert not re.findall(r"https?://(?!example)", path.read_text(encoding="utf-8")), path


def test_public_cas_are_declared_out_of_scope(admin):
    assert "can't get certificates from public authorities" in admin.get("/settings").text
    assert "are out of scope" in admin.get("/help").text


def test_the_api_reference_matches_the_real_api(app, admin):
    real = set()
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/api/") or rule.rule == "/health":
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                shape = re.sub(r"<[^>]+>", "{}", rule.rule)
                view = app.view_functions[rule.endpoint]
                real.add((method, shape, getattr(view, "required_role", "nobody")))
    real.discard(("POST", "/api/certificates/{}/download/key", "operator"))  # described with its GET twin
    written = {(o["method"], re.sub(r"\{\w+\}", "{}", o["path"]), o["role"]) for _, _, ops in apidoc.GROUPS for o in ops}
    assert written == real
    spec = admin.get("/api/openapi.json").get_json()
    assert spec["openapi"] == "3.0.3" and "/api/certificates" in spec["paths"]


def test_errors_are_json_under_api_and_a_page_elsewhere(admin):
    assert admin.get("/api/nothing").get_json()["code"] == "not_found"
    assert "nothing at this address" in admin.get("/nothing").text


def test_a_stored_name_cannot_inject_html(admin):
    admin.certificate("<script>alert(1)</script>", usage="client", note="</script><img src=x>")
    for path in ("/", "/inventory", "/activity", "/inventory/report"):
        text = admin.get(path).text
        assert "<script>alert" not in text and "<img src=x" not in text


def test_command_line_renew(app, admin, db):
    aged(app, db, "due.example", 20)
    env = {**os.environ, "CERTMATE_DATA_DIR": str(app.core.data_dir), "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("CERTMATE_MASTER_KEY", None)
    done = subprocess.run([sys.executable, "-m", "certmate_clone", "renew"], cwd=HOME, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and "Renewed: due.example" in done.stdout, done.stderr
