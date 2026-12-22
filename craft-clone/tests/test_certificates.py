"""The private CA, certificates, expiry and renewal."""
import datetime as dt
import ipaddress
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from certmate_clone import core as core_module
from certmate_clone.core import expiry_state
from conftest import DAY


def load(text):
    return x509.load_pem_x509_certificate(text.encode() if isinstance(text, str) else text)


def aged(app, db, name, days_left, lifetime=90, **more):
    """A really issued certificate that expires in the given number of days."""
    from certmate_clone import clock
    end = int(clock.now() + days_left * DAY)
    return app.core.create(db, "test", {"common_name": name, "key_type": "ecdsa-p256", "days": lifetime, **more}, end - lifetime * DAY, end)


@pytest.mark.parametrize("key_type, kind, size", [("rsa-2048", "RSA", 2048), ("rsa-3072", "RSA", 3072), ("rsa-4096", "RSA", 4096),
                                                  ("ecdsa-p256", "EC", 256), ("ecdsa-p384", "EC", 384)])
def test_every_key_type(admin, key_type, kind, size):
    made = admin.certificate(key_type=key_type)
    cert = load(made["pem"])
    key = serialization.load_pem_private_key(admin.post(f"/api/certificates/{made['id']}/download/key").data, None)
    assert key.key_size == size and kind in type(key).__name__.upper()
    assert key.public_key() == cert.public_key()


def test_the_chain_is_valid(admin):
    made = admin.certificate("www.example.com", sans=["example.com", "*.example.com", "10.0.0.5", "2001:db8::1"], days=60)
    download = lambda part: admin.get(f"/api/certificates/{made['id']}/download/{part}").data
    cert, ca = load(download("cert")), load(download("chain"))
    assert download("fullchain") == download("cert") + download("chain")
    cert.verify_directly_issued_by(ca)
    ca.verify_directly_issued_by(ca)
    verifier = PolicyBuilder().store(Store([ca]))
    assert verifier.build_server_verifier(x509.DNSName("example.com")).verify(cert, [])[-1] == ca
    verifier.build_server_verifier(x509.IPAddress(ipaddress.ip_address("10.0.0.5"))).verify(cert, [])
    with pytest.raises(VerificationError):
        verifier.build_server_verifier(x509.DNSName("other.example")).verify(cert, [])
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["www.example.com", "example.com", "*.example.com"]
    assert [str(a) for a in names.get_values_for_type(x509.IPAddress)] == ["10.0.0.5", "2001:db8::1"]
    assert abs((cert.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)).total_seconds() - 60 * DAY) < 120
    limits = ca.extensions.get_extension_for_class(x509.BasicConstraints)
    assert limits.critical and limits.value.ca and limits.value.path_length == 0
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca


def test_client_certificates(admin):
    made = admin.certificate("Sam Example", usage="client")
    use = load(made["pem"]).extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(use) == [ExtendedKeyUsageOID.CLIENT_AUTH] and made["sans"] == []


@pytest.mark.parametrize("data", [
    {}, {"common_name": ""}, {"common_name": "bad name"}, {"common_name": "-x.example"}, {"common_name": "a..b"}, {"common_name": "1.2.3.999"},
    {"common_name": "a.example", "sans": ["*.*.example"]}, {"common_name": "a.example", "sans": 5}, {"common_name": "a.example", "days": 0},
    {"common_name": "a.example", "days": 1826}, {"common_name": "a.example", "days": "x"}, {"common_name": "a.example", "key_type": "rsa-1024"},
    {"common_name": "a.example", "usage": "ca"}, {"common_name": "a.example", "auto_renew": "no"}, {"common_name": "x" * 60 + ".example"}])
def test_bad_input_is_refused(admin, data):
    answer = admin.post("/api/certificates", data)
    assert answer.status_code == 400 and answer.get_json()["error"]
    assert admin.get("/api/certificates").get_json()["total"] == 0


def test_names_are_put_in_standard_form(admin):
    made = admin.certificate("WWW.Example.COM.", sans="bücher.example, 010.example www.example.com")
    assert made["common_name"] == "www.example.com"
    assert made["sans"] == ["www.example.com", "xn--bcher-kva.example", "010.example"]


def test_a_certificate_cannot_outlive_the_ca(admin, now):
    now.move(days=3000)
    admin.login("admin")
    answer = admin.post("/api/certificates", {"common_name": "a.example", "key_type": "ecdsa-p256", "days": 800})
    assert answer.status_code == 400 and "outlive" in answer.get_json()["error"]


def test_list_search_filter_and_show(admin, app, db):
    aged(app, db, "good.example", 80, note="front desk")
    aged(app, db, "due.example", 20)
    aged(app, db, "late.example", 5)
    aged(app, db, "gone.example", -3)
    names = lambda query: sorted(c["common_name"] for c in admin.get(f"/api/certificates?{query}").get_json()["certificates"])
    assert names("") == ["due.example", "gone.example", "good.example", "late.example"]
    assert names("q=DESK") == ["good.example"] and names("q=late") == ["late.example"]
    assert names("status=valid") == ["good.example"] and names("status=expired") == ["gone.example"]
    assert names("status=expiring_soon") == ["due.example", "late.example"]
    assert names("status=due") == ["due.example"] and names("status=overdue") == ["late.example"]
    assert admin.get("/api/certificates?status=weird").status_code == 400
    one = admin.get("/api/certificates").get_json()["certificates"][0]
    shown = admin.get(f"/api/certificates/{one['id']}").get_json()
    assert shown["issuer"] == "CertMate Clone CA" and shown["pem"].startswith("-----BEGIN CERTIFICATE")
    assert "PRIVATE KEY" not in admin.get(f"/api/certificates/{one['id']}").text
    assert admin.get("/api/certificates/nothing").status_code == 404
    page = admin.get("/").text
    assert all(name in page for name in ("good.example", "due.example", "late.example", "gone.example"))


def test_the_threshold_decides_what_expires_soon(admin, app, db):
    made = aged(app, db, "a.example", 40)
    state = lambda: admin.get(f"/api/certificates/{made['id']}").get_json()["status"]
    assert state() == "valid"
    assert admin.call("PATCH", "/api/settings", {"renewal_threshold_days": 45}).status_code == 200
    assert state() == "expiring_soon"


@pytest.mark.parametrize("lifetime, left, threshold, status, renewal", [
    (90, 31, 30, "valid", None), (90, 30, 30, "expiring_soon", "due"), (90, 17, 30, "expiring_soon", "due"), (90, 15, 30, "expiring_soon", "overdue"),
    (90, 0, 30, "expired", None), (90, -5, 30, "expired", None), (30, 29, 30, "valid", None), (30, 11, 30, "valid", None), (30, 10, 30, "expiring_soon", "due")])
def test_expiry_state(lifetime, left, threshold, status, renewal):
    now = 1_800_000_000
    found = expiry_state(now + (left - lifetime) * DAY, now + left * DAY, threshold, now)
    assert (found["status"], found["renewal"]) == (status, renewal)
    assert expiry_state(0, now + DAY, 30, now, revoked=True)["status"] == "revoked"


def test_renew_makes_a_new_key_and_keeps_the_old_version(admin, app):
    made = admin.certificate("www.example.com", sans=["10.0.0.5"], days=45)
    old_key = admin.post(f"/api/certificates/{made['id']}/download/key").data
    renewed = admin.post(f"/api/certificates/{made['id']}/renew").get_json()
    assert renewed["id"] == made["id"] and renewed["serial"] != made["serial"] and renewed["sans"] == made["sans"]
    new_key = admin.post(f"/api/certificates/{made['id']}/download/key").data
    assert new_key != old_key
    assert serialization.load_pem_private_key(new_key, None).public_key() == load(renewed["pem"]).public_key()
    assert [p["serial"] for p in renewed["previous"]] == [made["serial"]]
    assert len(list((app.core.data_dir / "keys").glob(f"{made['id']}*"))) == 1, "the old private key must be gone"


def test_two_renewals_at_once_leave_one_consistent_certificate(admin, app):
    made = admin.certificate()
    results = []

    def renew():
        connection = app.core.connect()
        try:
            results.append(app.core.renew(connection, "test", made["id"])["serial"])
        except core_module.AppError as error:
            results.append(error.code)
        finally:
            connection.close()

    threads = [threading.Thread(target=renew) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    key = serialization.load_pem_private_key(admin.post(f"/api/certificates/{made['id']}/download/key").data, None)
    assert key.public_key() == load(admin.get(f"/api/certificates/{made['id']}").get_json()["pem"]).public_key()
    assert len(list((app.core.data_dir / "keys").glob(f"{made['id']}*"))) == 1 and len(results) == 4


def test_revoke_and_the_revocation_list(admin):
    made = admin.certificate()
    renewed = admin.post(f"/api/certificates/{made['id']}/renew").get_json()
    assert admin.post(f"/api/certificates/{made['id']}/revoke", {"reason": "because"}).status_code == 400
    assert admin.post(f"/api/certificates/{made['id']}/revoke", {"reason": "key_compromise"}).get_json()["status"] == "revoked"
    assert admin.post(f"/api/certificates/{made['id']}/revoke").status_code == 409
    assert admin.post(f"/api/certificates/{made['id']}/renew").status_code == 409
    assert admin.call("DELETE", f"/api/certificates/{made['id']}").status_code == 204
    crl = x509.load_pem_x509_crl(admin.get("/api/ca/crl").data)
    assert crl.is_signature_valid(load(admin.get("/api/ca/certificate").data).public_key())
    for serial in (made["serial"], renewed["serial"]):
        entry = crl.get_revoked_certificate_by_serial_number(int(serial, 16))
        assert entry.extensions.get_extension_for_class(x509.CRLReason).value.reason == x509.ReasonFlags.key_compromise


def test_delete_removes_the_key_file(admin, app):
    made = admin.certificate()
    assert list((app.core.data_dir / "keys").glob(f"{made['id']}*"))
    assert admin.call("DELETE", f"/api/certificates/{made['id']}").status_code == 204
    assert not list((app.core.data_dir / "keys").glob(f"{made['id']}*"))
    assert admin.get(f"/api/certificates/{made['id']}").status_code == 404


def test_private_key_download_needs_a_role_and_is_logged(people):
    made = people["admin"].certificate()
    path = f"/api/certificates/{made['id']}/download/key"
    assert people["viewer"].post(path).status_code == 403
    assert people["operator"].get(path).status_code == 405, "a plain link must not fetch a key"
    answer = people["operator"].post(path)
    assert b"BEGIN PRIVATE KEY" in answer.data and answer.headers["Cache-Control"] == "no-store"
    log = people["viewer"].get("/api/activity?action=downloaded").get_json()["entries"]
    assert [(e["actor"], e["kind"], e["name"]) for e in log] == [("operator", "private key", "www.example.com")]


def test_the_renewal_job(admin, app, db):
    due = aged(app, db, "due.example", 20)
    expired = aged(app, db, "expired.example", -2)
    fine = aged(app, db, "fine.example", 60)
    manual = aged(app, db, "manual.example", 5, auto_renew=False)
    revoked = aged(app, db, "revoked.example", 5)
    app.core.revoke(db, "test", revoked["id"])
    result = app.core.run_renewals(db)
    assert sorted(result["renewed"]) == ["due.example", "expired.example"] and result["failed"] == []
    current = {c["id"]: c for c in app.core.certificates(db)}
    assert current[due["id"]]["status"] == current[expired["id"]]["status"] == "valid"
    assert current[due["id"]]["days_left"] in (89, 90)
    for same in (fine, manual):
        assert current[same["id"]]["serial"] == same["serial"]
    assert app.core.run_renewals(db)["renewed"] == [], "a second run has nothing left to do"


def test_the_renewal_job_can_be_switched_off(admin, app, db):
    aged(app, db, "due.example", 20)
    admin.call("PATCH", "/api/settings", {"auto_renew_enabled": False})
    assert admin.post("/api/renewals/run").get_json() == {"renewed": [], "failed": [], "enabled": False}


def test_one_failed_renewal_does_not_stop_the_others(admin, app, db, monkeypatch):
    aged(app, db, "a.example", 20)
    aged(app, db, "b.example", 20)
    real = core_module.pki.issue

    def issue(ca, key, name, *rest):
        if name == "a.example":
            raise core_module.AppError("no luck")
        return real(ca, key, name, *rest)

    monkeypatch.setattr(core_module.pki, "issue", issue)
    assert app.core.run_renewals(db) == {"renewed": ["b.example"], "failed": ["a.example"], "enabled": True}
    app.core.run_renewals(db)
    failures = admin.get("/api/activity?action=failed").get_json()["entries"]
    assert len(failures) == 1 and failures[0]["details"]["error"] == "no luck", "the same failure is logged once"


def test_auto_renew_switch(admin):
    made = admin.certificate()
    assert admin.call("PATCH", f"/api/certificates/{made['id']}", {"auto_renew": False}).get_json()["auto_renew"] is False
    assert admin.call("PATCH", f"/api/certificates/{made['id']}", {"serial": "1"}).status_code == 400
