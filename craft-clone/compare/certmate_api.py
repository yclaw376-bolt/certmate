"""복제품을 밖에서 HTTP로만 시험한다: 권한, CSRF, 개인키 보호, 체인, 폐기, 백업, 기록 위변조."""
import json, re, socket, ssl, sys, tempfile, threading, urllib.error, urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
B, DATA, PW = sys.argv[2], Path(sys.argv[1]), "Check-Admin-2026!x"
bad = 0
def ok(n, v, x=""):
    global bad; bad += not v; print("ok  " if v else "FAIL", n, x)
class NoR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
class C:
    def __init__(s, key=None): s.o = urllib.request.build_opener(NoR, urllib.request.HTTPCookieProcessor(CookieJar())); s.key = key; s.csrf = ""
    def __call__(s, m, p, d=None, csrf=True, form=False):
        h = {}; data = None
        if d is not None:
            data = urllib.parse.urlencode(d).encode() if form else json.dumps(d).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        elif m != "GET": data = b"{}"; h["Content-Type"] = "application/json"
        if s.key: h["Authorization"] = "Bearer " + s.key
        elif csrf: h["X-CSRF-Token"] = s.csrf
        try: r = s.o.open(urllib.request.Request(B + p, data, h, method=m), timeout=20)
        except urllib.error.HTTPError as e: r = e
        b = r.read(); s.h = r.headers
        try: j = json.loads(b)
        except ValueError: j = b
        return r.status if hasattr(r, "status") else r.code, j
    def login(s, u, p):
        t = s("GET", "/login")[1].decode(); s.csrf = re.search(r'name="csrf_token"[^>]*value="([^"]+)', t)[1]
        st, _ = s("POST", "/login", {"username": u, "password": p, "csrf_token": s.csrf}, form=True)
        if st == 302: s.csrf = max(re.findall(r'[0-9a-f]{64}', s("GET", "/")[1].decode()), key=len)
        return st
import urllib.parse
anon = C()
for p in ("/api/certificates", "/api/users", "/api/activity", "/api/settings", "/api/keys"): ok("비로그인 차단 " + p, anon("GET", p)[0] == 401)
ok("틀린 비밀번호 거부", C().login("admin", "wrong-password-x") != 302)
a = C(); ok("관리자 로그인", a.login("admin", PW) == 302)
ok("CSRF 없이 발급 거부", a("POST", "/api/certificates", {"common_name": "x.example.com"}, csrf=False)[0] == 403)
st, c = a("POST", "/api/certificates", {"common_name": "chain.example.com", "sans": ["chain.example.com", "127.0.0.1"], "key_type": "ecdsa-p256", "days": 30})
ok("API 발급", st in (200, 201), "" if st < 300 else str(c)[:200])
cid = c.get("id") or c["certificate"]["id"]
full = a("GET", f"/api/certificates/{cid}/download/fullchain")[1]; certs = x509.load_pem_x509_certificates(full)
certs[0].verify_directly_issued_by(certs[1]); ok("발급 체인 검증", True, certs[0].subject.rfc4514_string())
st, key = a("POST", f"/api/certificates/{cid}/download/key"); k = load_pem_private_key(key, None)
ok("개인키가 인증서와 일치", k.public_key() == certs[0].public_key())
ok("세션 GET으로 개인키 받기 거부", a("GET", f"/api/certificates/{cid}/download/key")[0] == 405)
ok("디스크에 평문 개인키 없음", not any(b"PRIVATE KEY" in f.read_bytes() for f in DATA.rglob("*") if f.is_file()))
for r in ("viewer", "operator"): ok(r + " 계정 생성", a("POST", "/api/users", {"username": r + "1", "password": "Role-Check-2026!" + r, "role": r})[0] in (200, 201))
v, o = C(), C(); v.login("viewer1", "Role-Check-2026!viewer"); o.login("operator1", "Role-Check-2026!operator")
ok("viewer 목록 조회", v("GET", "/api/certificates")[0] == 200)
for n, m, p, d in (("발급", "POST", "/api/certificates", {"common_name": "v.example.com"}), ("개인키", "POST", f"/api/certificates/{cid}/download/key", {}), ("폐기", "POST", f"/api/certificates/{cid}/revoke", {}), ("삭제", "DELETE", f"/api/certificates/{cid}", None), ("외부 조사", "POST", "/api/inventory/probe", {"host": "127.0.0.1", "port": 18443}), ("사용자", "GET", "/api/users", None), ("백업", "POST", "/api/backup", {"passphrase": "x" * 16})):
    ok("viewer 거부: " + n, v(m, p, d)[0] == 403)
for n, m, p, d in (("사용자", "GET", "/api/users", None), ("설정 변경", "PATCH", "/api/settings", {"renewal_threshold_days": 1}), ("백업", "POST", "/api/backup", {"passphrase": "x" * 16})): ok("operator 거부: " + n, o(m, p, d)[0] == 403)
st, made = a("POST", "/api/keys", {"name": "t", "role": "viewer"}); tok = re.search(r"cmc_[\w-]+", json.dumps(made))[0]; kc = C(tok)
ok("API 키 조회 가능·발급 거부", kc("GET", "/api/certificates")[0] == 200 and kc("POST", "/api/certificates", {"common_name": "k.example.com"})[0] == 403)
ok("API 키 원문 미저장", not any(tok.encode() in f.read_bytes() for f in DATA.rglob("*") if f.is_file()))
# 조사
d = Path(tempfile.mkdtemp()); (d / "f").write_bytes(full); (d / "k").write_bytes(key)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(d / "f", d / "k"); ls = socket.create_server(("127.0.0.1", 18443))
def serve():
    while True:
        try: s, _ = ls.accept()
        except OSError: return
        try: ctx.wrap_socket(s, server_side=True).close()
        except OSError: pass
threading.Thread(target=serve, daemon=True).start()
st, p = a("POST", "/api/inventory/probe", {"host": "127.0.0.1", "port": 18443}); inv = json.dumps(a("GET", "/api/inventory")[1]); ok("인벤토리 조사", st == 200 and "18443" in inv and "chain.example.com" in inv, "응답 " + str(p)[:110])
import shutil; ls.close(); shutil.rmtree(d)
st, r = a("POST", f"/api/certificates/{cid}/renew"); ok("갱신", st == 200)
nid = next(i["id"] for i in (lambda j: j if isinstance(j, list) else j.get("certificates") or j.get("items"))(a("GET", "/api/certificates")[1]) if i["common_name"] == "chain.example.com" and i.get("status") not in ("superseded", "revoked"))
new = x509.load_pem_x509_certificates(a("GET", f"/api/certificates/{nid}/download/cert")[1])[0]; ok("갱신 시 새 키", new.public_key() != certs[0].public_key())
ok("폐기", a("POST", f"/api/certificates/{nid}/revoke", {"reason": "superseded"})[0] == 200)
crl = a("GET", "/api/ca/crl")[1]; crl = x509.load_pem_x509_crl(crl) if crl.startswith(b"-----") else x509.load_der_x509_crl(crl)
ok("CRL에 반영", crl.get_revoked_certificate_by_serial_number(new.serial_number) is not None)
st, b = a("POST", "/api/backup", {"passphrase": "long-passphrase-2026"}); raw = b if isinstance(b, bytes) else json.dumps(b).encode()
ok("백업 암호화", st == 200 and b"PRIVATE KEY" not in raw and b"chain.example.com" not in raw)
print("  검사:", str(a("GET", "/api/activity/verify")[1])[:120])
import sqlite3; db = next(f for f in DATA.rglob("*") if f.is_file() and f.read_bytes()[:6] == b"SQLite")
con = sqlite3.connect(db); tb = next(t for (t,) in con.execute("select name from sqlite_master where type='table'") if "activ" in t)
try:
    con.execute(f"update {tb} set actor='mallory' where rowid=2"); con.commit(); print("  DB 직접 수정됨")
except sqlite3.DatabaseError as e:
    print("  DB가 수정을 막음:", e)
    for (n,) in con.execute("select name from sqlite_master where type='trigger'").fetchall(): con.execute(f"drop trigger {n}")
    con.execute(f"update {tb} set actor='mallory' where rowid=2"); con.commit()
con.close(); r = a("GET", "/api/activity/verify")[1]; ok("위변조 감지", not (r.get("ok") or r.get("valid") or r.get("intact")), str(r)[:120])
n = 0
for n in range(1, 30):
    if C().login("viewer1", "bad-password-zz") == 429: break
ok("로그인 시도 제한", n < 29, f"{n}회째 차단")
print("실패", bad)
