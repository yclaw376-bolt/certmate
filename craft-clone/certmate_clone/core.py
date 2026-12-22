"""Ties the database, the vault and the activity log together, and holds what the
app can do with certificates. Pages, the API, the renewal job and the command
line all go through here, so the rules are the same everywhere."""
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import activity, clock, pki, probe, webhook
from .db import SCHEMA, connect, get_setting, set_setting, transaction
from .errors import AppError
from .vault import Vault, VaultError

DAY = 86400


def renewal_window(not_before: int, not_after: int, threshold_days: int) -> float:
    """Seconds before expiry when a renewal falls due.

    The threshold applies as it is when it's at most half the certificate's
    lifetime. Shorter-lived certificates renew with a third of it left, so a
    fresh certificate is never due on the day it's made.
    """
    lifetime = not_after - not_before
    window = threshold_days * DAY
    return window if window <= lifetime / 2 else lifetime / 3


def expiry_state(not_before: int, not_after: int, threshold_days: int, now: int, revoked: bool = False) -> dict:
    window = renewal_window(not_before, not_after, threshold_days)
    left = not_after - now
    status, renewal = "valid", None
    if revoked:
        status = "revoked"
    elif left <= 0:
        status = "expired"
    elif left <= window:
        status, renewal = "expiring_soon", "overdue" if left <= window / 2 else "due"
    return {
        "status": status, "renewal": renewal, "state": renewal or status,
        "days_left": left // DAY if left > 0 else -(-left // DAY), "renews_at": int(not_after - window),
    }


class Core:
    def __init__(self, data_dir, env_key=None, key_file=None, probe_timeout=4.0, deploy_port=443, webhook_wait=False):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "certmate.db"
        existing = self.db_path.exists()
        key_path = Path(key_file) if key_file else self.data_dir / "master.key"
        if existing and not env_key and not key_path.exists():
            raise VaultError(f"The database exists but its master key is missing ({key_path}). Put the key back, or restore a backup.")
        self.vault = Vault.open(self.data_dir, env_key, key_file)
        self.log_key = self.vault.derive("activity")
        self.probe_timeout, self.deploy_port, self.webhook_wait = probe_timeout, deploy_port, webhook_wait
        db = connect(self.db_path)
        try:
            db.executescript(SCHEMA)
            known = get_setting(db, "master_key_check")
            if known is None:
                set_setting(db, "master_key_check", self.vault.fingerprint())
            elif known != self.vault.fingerprint():
                raise VaultError("This is not the master key this data was encrypted with.")
        finally:
            db.close()

    def connect(self):
        return connect(self.db_path)

    def log(self, db, actor, action, kind, name, **details):
        activity.record(db, self.log_key, actor, action, kind, name, **details)

    def announce(self, db, event, data):
        webhook.notify(db, self.vault, event, data, wait=self.webhook_wait)

    # ---- certificate authority ----

    def create_ca(self, db, actor, name="CertMate Clone CA"):
        cert, key = pki.create_ca(name, clock.now())
        key_name = f"ca-{uuid.uuid4().hex[:12]}"
        self.vault.store_key(key_name, pki.key_pem(key))
        db.execute("INSERT INTO ca (id, pem, key_name, created_at) VALUES (1, ?, ?, ?)",
                   (pki.pem(cert), key_name, clock.now()))
        self.log(db, actor, "created", "certificate authority", name)

    def ca(self, db):
        row = db.execute("SELECT * FROM ca").fetchone()
        if not row:
            raise AppError("There is no certificate authority yet. Finish the first-run page.", 409, "setup_required")
        return x509.load_pem_x509_certificate(row["pem"].encode()), row

    def _ca_with_key(self, db):
        cert, row = self.ca(db)
        return cert, serialization.load_pem_private_key(self.vault.load_key(row["key_name"]), None)

    def ca_info(self, db):
        cert, row = self.ca(db)
        return {**pki.describe(cert), "created_at": row["created_at"], "pem": row["pem"]}

    def crl(self, db) -> bytes:
        cert, key = self._ca_with_key(db)
        rows = db.execute("SELECT * FROM revocations ORDER BY revoked_at").fetchall()
        return pki.build_crl(cert, key, rows, clock.now()).public_bytes(serialization.Encoding.PEM)

    # ---- certificates ----

    def view(self, db, row) -> dict:
        info = {k: row[k] for k in (
            "id", "common_name", "usage", "key_type", "days", "note", "serial", "fingerprint", "not_before",
            "not_after", "created_at", "renewed_at", "revoked_at", "revoke_reason", "renew_error",
            "deploy_tls", "deploy_dns", "deploy_checked_at")}
        info.update(sans=json.loads(row["sans"]), auto_renew=bool(row["auto_renew"]),
                    key_label=pki.KEY_TYPES[row["key_type"]])
        info.update(expiry_state(row["not_before"], row["not_after"], get_setting(db, "renewal_threshold_days"),
                                 clock.now(), row["revoked_at"] is not None))
        return info

    def _row(self, db, cert_id):
        row = db.execute("SELECT * FROM certificates WHERE id = ?", (cert_id,)).fetchone()
        if not row:
            raise AppError("That certificate doesn't exist.", 404, "not_found")
        return row

    def get(self, db, cert_id):
        row = self._row(db, cert_id)
        ca = self.ca(db)[0]
        previous = [dict(r) for r in db.execute(
            "SELECT serial, not_before, not_after, replaced_at FROM superseded WHERE certificate_id = ? ORDER BY replaced_at DESC",
            (cert_id,))]
        return {**self.view(db, row), "issuer": pki.describe(ca)["subject"], "pem": row["pem"], "previous": previous}

    def certificates(self, db, q="", status="", usage=""):
        items = [self.view(db, r) for r in db.execute("SELECT * FROM certificates ORDER BY common_name COLLATE NOCASE, created_at")]
        q = q.strip().lower()
        if q:
            items = [c for c in items if any(q in t.lower() for t in (c["common_name"], c["note"], *c["sans"]))]
        if status:
            if status not in ("valid", "expiring_soon", "due", "overdue", "expired", "revoked"):
                raise AppError("Unknown status filter.")
            items = [c for c in items if status in (c["status"], c["state"])]
        if usage:
            items = [c for c in items if c["usage"] == usage]
        return items

    def create(self, db, actor, data: dict, not_before=None, not_after=None):
        """not_before and not_after are for back-dated sample data and tests, and aren't offered by the API."""
        if not isinstance(data, dict):
            raise AppError("Send the certificate's details as a JSON object.")
        usage = data.get("usage", "server")
        if usage not in ("server", "client"):
            raise AppError("The usage must be server or client.")
        common_name = data.get("common_name")
        if not isinstance(common_name, str) or not common_name.strip():
            raise AppError("Enter a common name.")
        common_name = common_name.strip()
        extra = data.get("sans") or []
        if isinstance(extra, str):
            extra = extra.replace(",", " ").split()
        if not isinstance(extra, list) or not all(isinstance(n, str) for n in extra) or len(extra) > 100:
            raise AppError("The additional names must be a list of up to 100 names.")
        sans = [pki.normal_name(n) for n in extra if n.strip()]
        if usage == "server":
            common_name = pki.normal_name(common_name)
            sans.insert(0, common_name)
        sans = list(dict.fromkeys(sans))
        if len(common_name) > 64 or not common_name.isprintable():
            raise AppError("The common name can have at most 64 printable characters.")
        key_type = data.get("key_type") or get_setting(db, "default_key_type")
        if key_type not in pki.KEY_TYPES:
            raise AppError("Choose one of these key types: " + ", ".join(pki.KEY_TYPES) + ".")
        days = data.get("days")
        days = whole_number(get_setting(db, "default_days") if days is None else days, 1, pki.MAX_DAYS, "The number of days")
        auto_renew = data.get("auto_renew", get_setting(db, "default_auto_renew"))
        if not isinstance(auto_renew, bool):
            raise AppError("auto_renew must be true or false.")
        note = str(data.get("note") or "").strip()[:500]
        now = clock.now()
        not_before = now - 300 if not_before is None else not_before
        not_after = now + days * DAY if not_after is None else not_after
        cert, key = pki.issue(*self._ca_with_key(db), common_name, sans, key_type, usage, not_before, not_after)
        info, cert_id = pki.describe(cert), uuid.uuid4().hex
        key_name = f"{cert_id}-{uuid.uuid4().hex[:8]}"
        self.vault.store_key(key_name, pki.key_pem(key))
        try:
            with transaction(db):
                db.execute(
                    "INSERT INTO certificates (id, common_name, sans, usage, key_type, days, auto_renew, note, pem, serial, "
                    "fingerprint, key_name, not_before, not_after, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cert_id, common_name, json.dumps(sans), usage, key_type, days, auto_renew, note, pki.pem(cert),
                     info["serial"], info["fingerprint"], key_name, not_before, not_after, now))
                self.log(db, actor, "created", "certificate", common_name, serial=info["serial"], days=days, key_type=key_type)
        except BaseException:
            self.vault.drop_key(key_name)
            raise
        self.announce(db, "certificate.created", {"common_name": common_name, "not_after": not_after})
        return self.get(db, cert_id)

    def renew(self, db, actor, cert_id, automatic=False):
        """A new key and certificate for the same names. The old version is kept for reference, without its key."""
        old = self._row(db, cert_id)
        if old["revoked_at"]:
            raise AppError("A revoked certificate can't be renewed. Create a new one instead.", 409, "revoked")
        now = clock.now()
        not_before, not_after = now - 300, now + old["days"] * DAY
        cert, key = pki.issue(*self._ca_with_key(db), old["common_name"], json.loads(old["sans"]), old["key_type"],
                              old["usage"], not_before, not_after)
        info, key_name = pki.describe(cert), f"{cert_id}-{uuid.uuid4().hex[:8]}"
        self.vault.store_key(key_name, pki.key_pem(key))
        try:
            with transaction(db):
                changed = db.execute(
                    "UPDATE certificates SET pem=?, serial=?, fingerprint=?, key_name=?, not_before=?, not_after=?, renewed_at=?, "
                    "renew_error=NULL, deploy_tls=NULL, deploy_dns=NULL, deploy_checked_at=NULL "
                    "WHERE id=? AND serial=? AND revoked_at IS NULL",
                    (pki.pem(cert), info["serial"], info["fingerprint"], key_name, not_before, not_after, now, cert_id, old["serial"]),
                ).rowcount
                if not changed:
                    raise AppError("Someone else changed this certificate at the same time. Look at it again first.", 409, "conflict")
                db.execute(
                    "INSERT INTO superseded (serial, certificate_id, pem, fingerprint, not_before, not_after, replaced_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (old["serial"], cert_id, old["pem"], old["fingerprint"], old["not_before"], old["not_after"], now))
                self.log(db, actor, "renewed", "certificate", old["common_name"], serial=info["serial"],
                         replaces=old["serial"], automatic=automatic)
        except BaseException:
            self.vault.drop_key(key_name)
            raise
        self.vault.drop_key(old["key_name"])
        self.announce(db, "certificate.renewed", {"common_name": old["common_name"], "not_after": not_after})
        return self.get(db, cert_id)

    def revoke(self, db, actor, cert_id, reason="unspecified"):
        if reason not in pki.REASONS:
            raise AppError("Choose one of these reasons: " + ", ".join(pki.REASONS) + ".")
        with transaction(db):
            row, now = self._row(db, cert_id), clock.now()
            if row["revoked_at"]:
                raise AppError("This certificate is already revoked.", 409, "revoked")
            db.execute("UPDATE certificates SET revoked_at = ?, revoke_reason = ? WHERE id = ?", (now, reason, cert_id))
            versions = [row, *db.execute(
                "SELECT * FROM superseded WHERE certificate_id = ? AND not_after > ?", (cert_id, now)).fetchall()]
            for version in versions:
                db.execute("INSERT INTO revocations (serial, common_name, revoked_at, reason, not_after) VALUES (?,?,?,?,?)",
                           (version["serial"], row["common_name"], now, reason, version["not_after"]))
            self.log(db, actor, "revoked", "certificate", row["common_name"], serial=row["serial"], reason=reason)
        self.announce(db, "certificate.revoked", {"common_name": row["common_name"], "reason": reason})
        return self.get(db, cert_id)

    def delete(self, db, actor, cert_id):
        with transaction(db):
            row = self._row(db, cert_id)
            db.execute("DELETE FROM certificates WHERE id = ?", (cert_id,))
            self.log(db, actor, "deleted", "certificate", row["common_name"], serial=row["serial"])
        self.vault.drop_key(row["key_name"])
        self.announce(db, "certificate.deleted", {"common_name": row["common_name"]})

    def update(self, db, actor, cert_id, data):
        if not isinstance(data, dict) or not data or set(data) - {"auto_renew", "note"}:
            raise AppError("Only auto_renew and note can be changed.")
        with transaction(db):
            row = self._row(db, cert_id)
            if "auto_renew" in data:
                if not isinstance(data["auto_renew"], bool):
                    raise AppError("auto_renew must be true or false.")
                db.execute("UPDATE certificates SET auto_renew = ? WHERE id = ?", (data["auto_renew"], cert_id))
                self.log(db, actor, "updated", "certificate", row["common_name"], auto_renew=data["auto_renew"])
            if "note" in data:
                db.execute("UPDATE certificates SET note = ? WHERE id = ?", (str(data["note"] or "").strip()[:500], cert_id))
                self.log(db, actor, "updated", "certificate", row["common_name"], note_changed=True)
        return self.get(db, cert_id)

    def download(self, db, actor, cert_id, part) -> tuple[str, bytes]:
        row = self._row(db, cert_id)
        chain = self.ca(db)[1]["pem"]
        safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in row["common_name"].replace("*", "wildcard"))
        if part == "key":
            data = self.vault.load_key(row["key_name"])
            self.log(db, actor, "downloaded", "private key", row["common_name"], serial=row["serial"])
            return f"{safe}.key.pem", data
        text = {"cert": row["pem"], "chain": chain, "fullchain": row["pem"] + chain}.get(part)
        if text is None:
            raise AppError("Choose cert, chain, fullchain or key.", 404, "not_found")
        return f"{safe}.{part}.pem", text.encode()

    def run_renewals(self, db, actor="renewal job") -> dict:
        """Renew what's due and has auto-renew on. One failure never stops the rest."""
        done = {"renewed": [], "failed": [], "enabled": get_setting(db, "auto_renew_enabled")}
        if done["enabled"]:
            for item in self.certificates(db):
                if not item["auto_renew"] or item["status"] not in ("expiring_soon", "expired"):
                    continue
                try:
                    self.renew(db, actor, item["id"], automatic=True)
                    done["renewed"].append(item["common_name"])
                except (AppError, VaultError, OSError) as error:
                    message = getattr(error, "message", None) or type(error).__name__
                    if item["renew_error"] != message:  # say it once, not every hour
                        with transaction(db):
                            db.execute("UPDATE certificates SET renew_error = ? WHERE id = ?", (message, item["id"]))
                            self.log(db, actor, "failed", "certificate renewal", item["common_name"], error=message)
                        self.announce(db, "certificate.renewal_failed", {"common_name": item["common_name"], "error": message})
                    done["failed"].append(item["common_name"])
        self._announce_expiring(db)
        return done

    def _announce_expiring(self, db):
        for note in self.notifications(db):
            fresh = db.execute("INSERT OR IGNORE INTO announced (notification, ts) VALUES (?, ?)",
                               (note["id"], clock.now())).rowcount
            if fresh:
                self.announce(db, "certificate.expiring", {k: note[k] for k in ("name", "state", "not_after", "source")})

    # ---- is the certificate really in use? ----

    def check_deployment(self, db, cert_ids: list[str]) -> list[dict]:
        rows = [self._row(db, i) for i in cert_ids]

        def look(row):
            host = next((n for n in json.loads(row["sans"]) if not n.startswith("*.")), None)
            if row["usage"] == "client" or not host:
                return "na", "na"
            dns = "na" if pki.is_ip(host) else "ok" if probe.resolves(host) else "fail"
            if dns == "fail":
                return "unreachable", dns
            try:
                found = pki.describe(probe.fetch(host, self.deploy_port, self.probe_timeout))
            except AppError:
                return "unreachable", dns
            return "match" if found["fingerprint"] == row["fingerprint"] else "mismatch", dns

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(look, rows))
        with transaction(db):
            for row, (tls, dns) in zip(rows, results):
                db.execute("UPDATE certificates SET deploy_tls=?, deploy_dns=?, deploy_checked_at=? WHERE id=? AND serial=?",
                           (tls, dns, clock.now(), row["id"], row["serial"]))
        return [self.view(db, self._row(db, i)) for i in cert_ids]

    # ---- inventory ----

    def probe_endpoint(self, db, actor, host, port):
        host = pki.normal_name(host if isinstance(host, str) else "")
        if host.startswith("*."):
            raise AppError("Enter one host, not a wildcard.")
        port = whole_number(port, 1, 65535, "The port")
        error, cert = None, None
        try:
            cert = probe.fetch(host, port, self.probe_timeout)
        except AppError as problem:
            error = problem.message
        now = clock.now()
        with transaction(db):
            print_ = None
            if cert is not None:
                print_ = pki.describe(cert)["fingerprint"]
                db.execute("INSERT INTO discovered (fingerprint, pem, first_seen, last_seen) VALUES (?,?,?,?) "
                           "ON CONFLICT (fingerprint) DO UPDATE SET last_seen = excluded.last_seen",
                           (print_, pki.pem(cert), now, now))
            db.execute("INSERT INTO endpoints (host, port, fingerprint, error, checked_at, created_at) VALUES (?,?,?,?,?,?) "
                       "ON CONFLICT (host, port) DO UPDATE SET fingerprint=excluded.fingerprint, error=excluded.error, "
                       "checked_at=excluded.checked_at", (host, port, print_, error, now, now))
            self._drop_unseen(db)
            self.log(db, actor, "probed", "endpoint", f"{host}:{port}", found=cert is not None)
            row = db.execute("SELECT * FROM endpoints WHERE host = ? AND port = ?", (host, port)).fetchone()
        return dict(row)

    def rescan(self, db, actor):
        return [self.probe_endpoint(db, actor, e["host"], e["port"]) for e in self.endpoints(db)]

    def remove_endpoint(self, db, actor, endpoint_id):
        with transaction(db):
            row = db.execute("SELECT * FROM endpoints WHERE id = ?", (endpoint_id,)).fetchone()
            if not row:
                raise AppError("That endpoint doesn't exist.", 404, "not_found")
            db.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))
            self._drop_unseen(db)
            self.log(db, actor, "deleted", "endpoint", f"{row['host']}:{row['port']}")

    @staticmethod
    def _drop_unseen(db):
        db.execute("DELETE FROM discovered WHERE fingerprint NOT IN (SELECT fingerprint FROM endpoints WHERE fingerprint IS NOT NULL)")

    @staticmethod
    def endpoints(db):
        return [dict(r) for r in db.execute("SELECT * FROM endpoints ORDER BY host, port")]

    def inventory(self, db) -> list[dict]:
        threshold, now = get_setting(db, "renewal_threshold_days"), clock.now()
        seen = {}
        for endpoint in self.endpoints(db):
            if endpoint["fingerprint"]:
                seen.setdefault(endpoint["fingerprint"], []).append(f"{endpoint['host']}:{endpoint['port']}")
        items, known = [], set()

        def add(pem_text, source, revoked=False, replaced=False, cert_id=None):
            info = pki.describe(x509.load_pem_x509_certificate(pem_text.encode()))
            if info["fingerprint"] in known:
                return
            known.add(info["fingerprint"])
            items.append({**info, **expiry_state(info["not_before"], info["not_after"], threshold, now, revoked),
                          "source": source, "superseded": replaced, "certificate_id": cert_id,
                          "endpoints": seen.get(info["fingerprint"], [])})

        for row in db.execute("SELECT * FROM certificates ORDER BY created_at DESC, common_name DESC"):
            add(row["pem"], "issued", row["revoked_at"] is not None, cert_id=row["id"])
        revoked = {r["serial"] for r in db.execute("SELECT serial FROM revocations")}
        for row in db.execute("SELECT * FROM superseded ORDER BY replaced_at DESC"):
            add(row["pem"], "issued", row["serial"] in revoked, replaced=True, cert_id=row["certificate_id"])
        for row in db.execute("SELECT * FROM discovered ORDER BY first_seen DESC"):
            add(row["pem"], "probed")
        return items

    # ---- notifications ----

    def notifications(self, db, user_id=None) -> list[dict]:
        """Made from the certificates each time, so a renewed one disappears by itself."""
        now = clock.now()
        snoozed = {}
        if user_id is not None:
            snoozed = {r["notification"]: r["until"] for r in db.execute(
                "SELECT * FROM snoozes WHERE user_id = ? AND until > ?", (user_id, now))}
        notes = []
        for item in self.inventory(db):
            if item["superseded"] or item["status"] not in ("expiring_soon", "expired"):
                continue
            key = f"{item['fingerprint'][:32]}-{item['state']}"
            notes.append({"id": key, "name": item["subject"], "snoozed_until": snoozed.get(key),
                          **{k: item[k] for k in ("status", "state", "days_left", "not_after", "source", "certificate_id", "endpoints")}})
        return sorted(notes, key=lambda n: n["not_after"])

    def snooze(self, db, user_id, notification, days):
        if notification not in {n["id"] for n in self.notifications(db)}:
            raise AppError("That notification no longer exists.", 404, "not_found")
        days = whole_number(days, 0, 90, "The number of days")
        if days:
            db.execute("INSERT INTO snoozes (user_id, notification, until) VALUES (?,?,?) "
                       "ON CONFLICT (user_id, notification) DO UPDATE SET until = excluded.until",
                       (user_id, notification, clock.now() + days * DAY))
        else:
            db.execute("DELETE FROM snoozes WHERE user_id = ? AND notification = ?", (user_id, notification))


def whole_number(value, low, high, what) -> int:
    try:
        if isinstance(value, (bool, float)):
            raise ValueError
        number = int(value)
    except (TypeError, ValueError):
        raise AppError(f"{what} must be a whole number.") from None
    if not low <= number <= high:
        raise AppError(f"{what} must be between {low} and {high}.")
    return number
