"""First run, sign-in, sessions, CSRF, the login limit, roles and API keys."""
import re

import pytest

from certmate_clone import auth
from conftest import PASSWORD, Person


def test_first_run_creates_the_administrator_once(fresh):
    person = Person(fresh)
    assert person.http.get("/").headers["Location"] == "/setup"
    assert person.http.get("/api/certificates").status_code == 503
    person.setup()
    page = person.get("/")
    assert page.status_code == 200 and "CertMate Clone" in page.text
    assert person.get("/api/ca").get_json()["subject"] == "CertMate Clone CA"
    stranger = Person(fresh)
    assert stranger.http.get("/setup").status_code == 302
    sent = stranger.http.post("/setup", data={"csrf_token": stranger.token("/login"), "username": "evil", "password": PASSWORD, "repeat": PASSWORD})
    assert sent.status_code == 302 and len(person.get("/api/users").get_json()["users"]) == 1


@pytest.mark.parametrize("username, password, repeat", [("admin", "short", "short"), ("admin", PASSWORD, "different one"), ("a b", PASSWORD, PASSWORD)])
def test_first_run_refuses_bad_input(fresh, username, password, repeat):
    person = Person(fresh)
    sent = person.http.post("/setup", data={"csrf_token": person.token("/setup"), "username": username, "password": password, "repeat": repeat})
    assert sent.status_code == 400
    assert person.http.get("/").headers["Location"] == "/setup"


def test_passwords_and_sessions_are_stored_hashed(admin, db):
    row = db.execute("SELECT password_hash FROM users").fetchone()
    assert row["password_hash"].startswith("scrypt:") and PASSWORD not in row["password_hash"]
    cookie = admin.http.get_cookie("cm_session").value
    assert cookie not in [r["token_hash"] for r in db.execute("SELECT token_hash FROM sessions")]


def test_login_logout_and_cookie_flags(admin, app):
    person = Person(app)
    assert person.http.get("/").headers["Location"].startswith("/login")
    assert person.login("admin", "wrong password").status_code == 401
    answer = person.login("admin")
    cookie = next(c for c in answer.headers.getlist("Set-Cookie") if c.startswith("cm_session"))
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" not in cookie
    old = person.http.get_cookie("cm_session").value
    assert person.http.post("/logout", data={"csrf_token": person.csrf}).status_code == 302
    person.http.set_cookie("cm_session", old)
    assert person.http.get("/api/certificates").status_code == 401, "a signed-out session must stay dead"


def test_cookie_is_secure_over_https(admin, app):
    client = app.test_client()
    page = client.get("/login", base_url="https://localhost").text
    token = re.search(r'csrf_token" value="([^"]+)', page).group(1)
    answer = client.post("/login", base_url="https://localhost", data={"csrf_token": token, "username": "admin", "password": PASSWORD})
    assert answer.status_code == 302
    assert any(c.startswith("cm_session") and "Secure" in c for c in answer.headers.getlist("Set-Cookie"))


def test_sessions_expire(admin, now):
    assert admin.get("/api/ca").status_code == 200
    now.move(seconds=auth.SESSION_SECONDS + 1)
    assert admin.get("/api/ca").status_code == 401


@pytest.mark.parametrize("target, lands", [("/inventory", "/inventory"), ("//evil.example", "/"), ("https://evil.example", "/"), ("/\\evil.example", "/")])
def test_login_only_returns_to_our_own_pages(admin, app, target, lands):
    person = Person(app)
    answer = person.http.post("/login", data={"csrf_token": person.token("/login"), "username": "admin", "password": PASSWORD, "next": target})
    assert answer.headers["Location"] == lands


def test_login_limit(admin, app, now):
    person = Person(app)
    for _ in range(auth.MAX_PER_NAME):
        assert person.login("admin", "wrong password").status_code == 401
    assert person.login("admin").status_code == 429, "even the right password has to wait"
    now.move(seconds=auth.WINDOW + 1)
    assert person.login("admin").status_code == 302


def test_login_limit_per_address(admin, app):
    person = Person(app)
    codes = [person.login(f"user{i}", "wrong password").status_code for i in range(auth.MAX_PER_ADDRESS + 1)]
    assert codes[-1] == 429 and set(codes[:-1]) == {401}


def test_every_state_changing_address_needs_the_csrf_token(admin, app):
    checked = 0
    for rule in app.url_map.iter_rules():
        for method in rule.methods - {"GET", "HEAD", "OPTIONS"}:
            path = re.sub(r"<int:\w+>", "1", rule.rule)
            path = re.sub(r"<[^>]+>", "x", path)
            for headers in ({}, {"X-CSRF-Token": "0" * 64}):
                answer = admin.http.open(path, method=method, json={}, headers=headers)
                assert answer.status_code == 403, f"{method} {path} gave {answer.status_code}"
            checked += 1
    assert checked >= 20


def test_login_needs_a_csrf_token_too(admin, app):
    client = app.test_client()
    assert client.post("/login", data={"username": "admin", "password": PASSWORD}).status_code == 403


def test_a_token_from_another_session_is_refused(people):
    answer = people["admin"].call("POST", "/api/certificates", {"common_name": "a.example"}, headers={"X-CSRF-Token": people["viewer"].csrf})
    assert answer.status_code == 403


# What each role may do. The sweep below makes sure no address is forgotten here.
OPERATOR = {("POST", "/api/certificates"), ("PATCH", "/api/certificates/<cert_id>"), ("DELETE", "/api/certificates/<cert_id>"),
            ("POST", "/api/certificates/<cert_id>/renew"), ("POST", "/api/certificates/<cert_id>/revoke"),
            ("GET", "/api/certificates/<cert_id>/download/key"), ("POST", "/api/certificates/<cert_id>/download/key"),
            ("POST", "/api/certificates/check"), ("POST", "/api/renewals/run"), ("POST", "/api/inventory/probe"),
            ("POST", "/api/inventory/scan"), ("DELETE", "/api/inventory/endpoints/<int:endpoint_id>")}
ADMIN = {("GET", "/api/settings"), ("PATCH", "/api/settings"), ("POST", "/api/settings/webhook/test"), ("POST", "/api/backup"),
         ("GET", "/api/users"), ("POST", "/api/users"), ("PATCH", "/api/users/<int:user_id>"), ("DELETE", "/api/users/<int:user_id>"),
         ("GET", "/api/keys"), ("POST", "/api/keys"), ("DELETE", "/api/keys/<int:key_id>")}


def test_roles_are_enforced_on_every_address(people, app):
    seen = set()
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/"):
            continue
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            place = (method, rule.rule)
            seen.add(place)
            path = re.sub(r"<int:\w+>", "999", re.sub(r"<(?!int)[^>]+>", "x", rule.rule))
            viewer = people["viewer"].call(method, path, {} if method != "GET" else None).status_code
            operator = people["operator"].call(method, path, {} if method != "GET" else None).status_code
            assert (viewer == 403) == (place in OPERATOR | ADMIN) or path.endswith("/password"), (place, viewer)
            assert (operator == 403) == (place in ADMIN) or path.endswith("/password"), (place, operator)
            assert app.test_client().open(path, method=method).status_code == 401, place
    assert OPERATOR | ADMIN <= seen


def test_pages_hide_what_a_role_cannot_do(people):
    people["admin"].certificate()
    viewer, operator = people["viewer"].get("/").text, people["operator"].get("/").text
    assert 'id="create"' not in viewer and 'data-do="delete"' not in viewer and 'data-part="key"' not in viewer
    assert 'id="create"' in operator and 'data-part="key"' in operator
    for person in (people["viewer"], people["operator"]):
        page = person.get("/settings").text
        assert 'id="backup-form"' not in page and 'id="user-form"' not in page and 'id="webhook-form"' not in page


def test_users_can_be_managed(people, app):
    admin = people["admin"]
    users = {u["username"]: u["id"] for u in admin.get("/api/users").get_json()["users"]}
    assert "password_hash" not in admin.get("/api/users").text
    assert admin.post("/api/users", {"username": "VIEWER", "password": PASSWORD}).status_code == 409
    assert admin.call("PATCH", f"/api/users/{users['viewer']}", {"role": "operator"}).status_code == 200
    assert people["viewer"].certificate("new.example")["common_name"] == "new.example", "a new role counts right away"
    assert admin.call("PATCH", f"/api/users/{users['viewer']}", {"password": "another password"}).status_code == 200
    assert people["viewer"].get("/api/ca").status_code == 401, "a new password signs the person out"
    assert admin.call("DELETE", f"/api/users/{users['operator']}").status_code == 204
    assert people["operator"].get("/api/ca").status_code == 401


def test_the_last_administrator_stays(admin):
    me = admin.get("/api/users").get_json()["users"][0]["id"]
    assert admin.call("DELETE", f"/api/users/{me}").status_code == 409
    assert admin.call("PATCH", f"/api/users/{me}", {"role": "viewer"}).status_code == 409


def test_changing_your_own_password(people, app):
    viewer = people["viewer"]
    assert viewer.post("/api/account/password", {"current": "wrong", "new": "brand new password"}).status_code == 403
    assert viewer.post("/api/account/password", {"current": PASSWORD, "new": "brand new password"}).status_code == 204
    assert viewer.get("/api/ca").status_code == 200
    assert Person(app).login("viewer").status_code == 401
    assert Person(app).login("viewer", "brand new password").status_code == 302


def bearer(app, token, method, path, json=None):
    return app.test_client().open(path, method=method, json=json, headers={"Authorization": f"Bearer {token}"})


def test_api_keys_are_shown_once_and_stored_hashed(admin, app, db, now):
    made = admin.post("/api/keys", {"name": "script", "role": "operator", "days": 30}).get_json()
    assert made["token"].startswith("cmc_")
    assert made["token"] not in admin.get("/api/keys").text and made["token"] not in admin.get("/settings").text
    assert made["token"] not in "".join(str(tuple(r)) for r in db.execute("SELECT * FROM api_keys"))
    # A key needs no CSRF token, and has only its own role.
    assert bearer(app, made["token"], "POST", "/api/certificates", {"common_name": "key.example", "key_type": "ecdsa-p256"}).status_code == 201
    assert bearer(app, made["token"], "GET", "/api/users").status_code == 403
    assert bearer(app, made["token"] + "x", "GET", "/api/ca").status_code == 401
    assert app.test_client().get("/", headers={"Authorization": f"Bearer {made['token']}"}).status_code == 302, "keys are for the API only"
    now.move(days=31)
    assert bearer(app, made["token"], "GET", "/api/ca").status_code == 401


def test_a_key_never_outranks_its_owner_and_can_be_deleted(people, app):
    admin = people["admin"]
    second = admin.post("/api/users", {"username": "boss2", "password": PASSWORD, "role": "admin"}).get_json()["users"]
    owner = next(u["id"] for u in second if u["username"] == "boss2")
    boss = Person(app)
    boss.login("boss2")
    key = boss.post("/api/keys", {"name": "strong", "role": "admin"}).get_json()
    assert bearer(app, key["token"], "GET", "/api/users").status_code == 200
    admin.call("PATCH", f"/api/users/{owner}", {"role": "viewer"})
    assert bearer(app, key["token"], "GET", "/api/users").status_code == 403
    assert admin.call("DELETE", f"/api/keys/{key['id']}").status_code == 204
    assert bearer(app, key["token"], "GET", "/api/ca").status_code == 401


def test_a_bad_key_is_refused_even_with_a_good_session(admin):
    assert admin.call("GET", "/api/ca", headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_first_run_counts_as_a_sign_in(admin):
    assert admin.get("/api/users").get_json()["users"][0]["last_login"], "the administrator just signed in"


@pytest.mark.parametrize("words", [["--port", "8123"], ["serve", "--port", "8123"], ["--port", "8123", "serve"]])
def test_start_options_work_before_and_after_serve(words, monkeypatch):
    from certmate_clone import __main__ as command
    seen = {}
    monkeypatch.setattr(command, "serve", lambda args: seen.update(vars(args)))
    monkeypatch.setattr("sys.argv", ["certmate_clone", *words])
    monkeypatch.delenv("CERTMATE_HOST", raising=False)
    assert command.main() == 0
    assert (seen["host"], seen["port"], seen["renew_every"]) == ("127.0.0.1", 8123, 60)


def test_forms_never_put_what_was_typed_in_the_address(admin):
    """Without its script a form is sent the plain way, and a GET form would put a passphrase in the browser history."""
    found = 0
    for path in ("/", "/inventory", "/activity", "/notifications", "/settings", "/help"):
        for form in re.findall(r"<form[^>]*>", admin.get(path).text):
            found += 1
            assert 'method="post"' in form or "search-form" in form, f"{path}: {form}"
    assert found > 10
    assert admin.http.post("/settings", data={"passphrase": "a very long passphrase"}).status_code in (403, 405)
