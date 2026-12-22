"""What the API reference page and /api/openapi.json say. Tests check it against the real routes."""
import json
import re

from markupsafe import Markup, escape

CERT = {"id": "4f0c…", "common_name": "www.example.com", "sans": ["www.example.com", "10.0.0.5"], "status": "valid",
        "renewal": None, "days_left": 89, "key_type": "ecdsa-p256", "auto_renew": True, "serial": "5b1e…"}
NEW = {"common_name": "www.example.com", "sans": ["example.com", "10.0.0.5"], "key_type": "ecdsa-p256", "days": 90, "auto_renew": True}


def op(method, path, title, role, text="", fields=(), body=None, answer=None, code=200):
    return {"method": method, "path": path, "title": title, "role": role, "text": text, "fields": fields,
            "needs": any("required" in kind for _, kind, _ in fields),
            "body": body, "answer": answer, "code": code, "id": f"{method}-{path.strip('/').replace('/', '-').replace('{', '').replace('}', '')}".lower()}


GROUPS = [
    ("certificates", "Create and look after the certificates issued by the private CA.", [
        op("GET", "/api/certificates", "List certificates", "viewer", "Search and filter the certificates issued here.",
           [("q", "string", "Text in the name, the additional names or the note"),
            ("status", "string", "Enum: valid, expiring_soon, due, overdue, expired, revoked"), ("usage", "string", "Enum: server, client")],
           answer={"certificates": [CERT], "total": 1}),
        op("POST", "/api/certificates", "Create a certificate", "operator",
           "Makes a new key and a certificate signed by the private CA.",
           [("common_name", "string, required", "DNS name or IP address; any name for a client certificate"),
            ("sans", "array", "More DNS names and IP addresses"),
            ("key_type", "string", "Enum: rsa-2048, rsa-3072, rsa-4096, ecdsa-p256, ecdsa-p384. The default comes from Settings"),
            ("days", "integer", "1 to 1825"), ("usage", "string", "Enum: server, client. The default is server"),
            ("auto_renew", "boolean", "Renew by itself when due"), ("note", "string", "Free text")], NEW, CERT, 201),
        op("GET", "/api/certificates/{id}", "Show a certificate", "viewer", "All details, the certificate itself and its earlier versions.", answer=CERT),
        op("PATCH", "/api/certificates/{id}", "Change auto-renew or the note", "operator", "",
           [("auto_renew", "boolean", ""), ("note", "string", "")], {"auto_renew": False}, CERT),
        op("DELETE", "/api/certificates/{id}", "Delete a certificate", "operator",
           "Removes the certificate and its private key. It stays valid for whoever has a copy, so revoke it first if that matters.", code=204),
        op("POST", "/api/certificates/{id}/renew", "Renew a certificate", "operator", "Same names, new key, new dates.", answer=CERT),
        op("POST", "/api/certificates/{id}/revoke", "Revoke a certificate", "operator", "Adds it to the revocation list. This can't be undone.",
           [("reason", "string", "Enum: unspecified, key_compromise, superseded, cessation_of_operation, affiliation_changed")],
           {"reason": "key_compromise"}, {**CERT, "status": "revoked"}),
        op("GET", "/api/certificates/{id}/download/{part}", "Download the certificate", "viewer", "The part is cert, chain or fullchain. The answer is a PEM file."),
        op("GET", "/api/certificates/{id}/download/key", "Download the private key", "operator",
           "The answer is a PEM file, and the download is written to the activity log. A browser session uses POST instead of GET."),
        op("POST", "/api/certificates/check", "Check where certificates are in use", "operator",
           "Connects to port 443 of each name and compares the certificate found there.", [("ids", "array", "Leave out to check all")],
           {"ids": ["4f0c…"]}, {"certificates": [{**CERT, "deploy_tls": "match", "deploy_dns": "ok"}]}),
        op("POST", "/api/renewals/run", "Run the renewal job now", "operator", "Renews everything that is due and has auto-renew on.",
           answer={"renewed": ["www.example.com"], "failed": [], "enabled": True})]),
    ("authority", "The private certificate authority that signs everything here.", [
        op("GET", "/api/ca", "Show the CA", "viewer", answer={"subject": "CertMate Clone CA", "key": "ECDSA secp384r1"}),
        op("GET", "/api/ca/certificate", "Download the CA certificate", "viewer", "Install this file on the devices that should trust your certificates."),
        op("GET", "/api/ca/crl", "Download the revocation list", "viewer", "A freshly signed list of the revoked certificates, as PEM.")]),
    ("inventory", "Certificates issued here, plus those found on servers you probe.", [
        op("GET", "/api/inventory", "Show the inventory", "viewer", answer={"certificates": [{"subject": "www.example.com", "source": "issued"}], "endpoints": []}),
        op("GET", "/api/inventory/export.{kind}", "Export the inventory", "viewer", "The kind is csv or json."),
        op("POST", "/api/inventory/probe", "Probe a server", "operator", "Connects once and records the certificate the server shows.",
           [("host", "string, required", "DNS name or IP address"), ("port", "integer", "443 when left out")],
           {"host": "www.example.com", "port": 443}, {"id": 1, "host": "www.example.com", "port": 443, "error": None}),
        op("POST", "/api/inventory/scan", "Probe all saved servers again", "operator", answer={"endpoints": []}),
        op("DELETE", "/api/inventory/endpoints/{id}", "Forget a server", "operator", code=204)]),
    ("activity", "The hash-chained record of what happened.", [
        op("GET", "/api/activity", "List the activity", "viewer", "", [("q", "string", "Text to look for"), ("action", "string", "created, renewed, revoked…"),
           ("since", "integer", "Unix time"), ("before", "integer", "Entries older than this number"), ("limit", "integer", "1 to 1000")],
           answer={"entries": [{"id": 1, "actor": "admin", "action": "created", "kind": "certificate", "name": "www.example.com"}]}),
        op("GET", "/api/activity/verify", "Verify the log", "viewer", "Recalculates every seal and says where the log was changed, if it was.",
           answer={"ok": True, "entries": 12, "broken_at": None})]),
    ("notifications", "Notices about certificates that expire soon.", [
        op("GET", "/api/notifications", "List notifications", "viewer", answer={"notifications": [{"id": "9ab1…-due", "name": "www.example.com", "days_left": 17}]}),
        op("POST", "/api/notifications/{id}/snooze", "Snooze a notification", "viewer", "Hides it for you only. Use 0 to show it again.",
           [("days", "integer", "0 to 90")], {"days": 7}, {"notifications": []})]),
    ("settings", "Defaults, the webhook and the backup.", [
        op("GET", "/api/settings", "Show the settings", "admin", answer={"default_days": 90, "renewal_threshold_days": 30, "webhook_set": False}),
        op("PATCH", "/api/settings", "Change settings", "admin", "Send only what changes.",
           [("default_days", "integer", ""), ("renewal_threshold_days", "integer", ""), ("auto_renew_enabled", "boolean", ""),
            ("default_auto_renew", "boolean", ""), ("default_key_type", "string", ""), ("contact_email", "string", ""), ("webhook_url", "string", "Empty turns it off")],
           {"renewal_threshold_days": 21}, {"default_days": 90, "renewal_threshold_days": 21}),
        op("POST", "/api/settings/webhook/test", "Send a test to the webhook", "admin", answer={"delivered": True}),
        op("POST", "/api/backup", "Download a backup", "admin", "The answer is one file, encrypted with the passphrase.",
           [("passphrase", "string, required", "At least 12 characters")], {"passphrase": "…"})]),
    ("access", "People and API keys.", [
        op("GET", "/api/users", "List users", "admin", answer={"users": [{"id": 1, "username": "admin", "role": "admin"}]}),
        op("POST", "/api/users", "Add a user", "admin", "", [("username", "string, required", ""), ("password", "string, required", "At least 10 characters"),
           ("role", "string", "Enum: viewer, operator, admin")], {"username": "sam", "password": "…", "role": "viewer"}, {"users": []}, 201),
        op("PATCH", "/api/users/{id}", "Change a role or password", "admin", "", [("role", "string", ""), ("password", "string", "")], {"role": "operator"}, {"users": []}),
        op("DELETE", "/api/users/{id}", "Remove a user", "admin", "Also removes their API keys.", code=204),
        op("POST", "/api/account/password", "Change your own password", "viewer", "Only from a signed-in browser.",
           [("current", "string, required", ""), ("new", "string, required", "")], {"current": "…", "new": "…"}, code=204),
        op("GET", "/api/keys", "List API keys", "admin", "Never shows the keys themselves.", answer={"keys": [{"id": 1, "name": "backup script", "role": "viewer"}]}),
        op("POST", "/api/keys", "Create an API key", "admin", "The token is in this answer only. Only its hash is stored.",
           [("name", "string, required", ""), ("role", "string", "Enum: viewer, operator, admin"), ("days", "integer", "Leave out for a key that doesn't expire")],
           {"name": "backup script", "role": "viewer"}, {"id": 1, "name": "backup script", "token": "cmc_…"}, 201),
        op("DELETE", "/api/keys/{id}", "Delete an API key", "admin", code=204)]),
    ("health", "For monitoring.", [
        op("GET", "/health", "Check that the app is up", "nobody", "Needs no sign-in and says nothing else.", answer={"status": "ok"}),
        op("GET", "/api/openapi.json", "This reference as OpenAPI", "viewer")]),
]


def explain(text: str) -> tuple[list[str], str]:
    """The allowed values a field's text starts with, and the rest of it."""
    if not text.startswith("Enum: "):
        return [], text
    values, _, rest = text[6:].partition(". ")
    return values.split(", "), rest


def pretty(value) -> Markup:
    """A JSON sample with its keys and values marked for colouring."""
    lines = []
    for line in json.dumps(value, indent=4, ensure_ascii=False).split("\n"):
        indent, key, rest = re.fullmatch(r'( *)("[^"]*": )?(.*)', line).groups()
        end = "," if rest.endswith(",") else ""
        rest = rest.removesuffix(",")
        shown = escape(rest) if rest in ("{", "}", "[", "]", "{}", "[]") else Markup("<i>{}</i>").format(rest)
        lines.append(Markup("{}<b>{}</b>{}{}").format(indent, key or "", shown, end))
    return Markup("\n").join(lines)


def spec() -> dict:
    from . import __version__
    paths = {}
    for group, _, operations in GROUPS:
        for o in operations:
            entry = {"tags": [group], "summary": o["title"], "description": f"{o['text']} Role: {o['role']}.".strip(),
                     "responses": {str(o["code"]): {"description": "Success"}}}
            names = [p[1:-1] for p in o["path"].replace(".", "/").split("/") if p.startswith("{")]
            entry["parameters"] = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}} for n in names]

            def typed(kind, text):
                values, rest = explain(text)
                return {"type": kind.split(",")[0], **({"items": {"type": "string"}} if kind.startswith("array") else {}),
                        **({"enum": values} if values else {}), **({"description": rest} if rest else {})}

            if o["method"] == "GET":
                entry["parameters"] += [{"name": n, "in": "query", "schema": typed(k, t)} for n, k, t in o["fields"]]
            elif o["fields"]:
                entry["requestBody"] = {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {n: typed(k, t) for n, k, t in o["fields"]},
                    "required": [n for n, k, _ in o["fields"] if "required" in k]}}}}
            if o["role"] == "nobody":
                entry["security"] = []
            paths.setdefault(o["path"], {})[o["method"].lower()] = entry
    return {"openapi": "3.0.3", "info": {"title": "CertMate Clone API", "version": __version__}, "paths": paths,
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}, "security": [{"bearer": []}]}
