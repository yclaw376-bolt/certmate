"""Saves the app's own pages as still files in dist/, filled with sample data.

This is only a preview for looking at the design. Buttons that need the server
say so. The sample certificates are really issued, by a throwaway private CA.
"""
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

from certmate_clone import clock, create_app  # noqa: E402

HOSTS = [("api.example.com", 54), ("legacy.example.net", 31), ("mail.example.org", 5),
         ("shop.example.com", 17), ("vpn.example.org", -5), ("www.example.com", 79)]
PAGES = {"/": "index.html", "/redoc": "redoc/index.html",
         **{f"/{p}": f"{p}/index.html" for p in ("inventory", "activity", "notifications", "settings", "help")}}
DAY = 86400


def token(page: str) -> str:
    return page.split('name="csrf_token" value="')[1].split('"')[0]


def build(out: Path, work: Path) -> None:
    app = create_app(DATA_DIR=work, MASTER_KEY=None, KEY_FILE=None, PREVIEW=True)
    client, saved = app.test_client(), {}
    page = client.get("/setup").text
    saved["setup/index.html"] = page
    password = "sample-only-password"
    client.post("/setup", data={"csrf_token": token(page), "username": "admin", "password": password, "repeat": password})
    db, now = app.core.connect(), clock.now()
    log, app.core.log = app.core.log, lambda *_, **__: None  # nobody created the samples by hand, so the log doesn't say so
    for name, days in HOSTS:
        # Half a day extra, so the whole number of days is right all day.
        end = now + days * DAY + (DAY // 2 if days > 0 else -DAY // 2)
        made = app.core.create(db, "admin", {"common_name": name, "key_type": "ecdsa-p256", "days": 90}, end - 90 * DAY, end)
        tls, dns = ("mismatch", "na") if name.startswith("www") else ("unreachable", "fail")
        db.execute("UPDATE certificates SET deploy_tls = ?, deploy_dns = ?, deploy_checked_at = ? WHERE id = ?", (tls, dns, now, made["id"]))
    app.core.log = log
    for path, target in PAGES.items():
        if target:
            answer = client.get(path)
            assert answer.status_code == 200, (path, answer.status_code)
            saved[target] = answer.text
    db.close()
    client.delete_cookie("cm_session")
    saved["login/index.html"] = client.get("/login").text
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(ROOT / "certmate_clone" / "static", out / "static")
    for target, text in saved.items():
        path = out / target
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.replace(str(work), "data"), encoding="utf-8", newline="\n")
    print(f"Saved {len(saved)} pages to {out}")


if __name__ == "__main__":
    holder = ROOT / ".preview-data"
    holder.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=holder))
    try:
        build(ROOT / "dist", folder)
    finally:
        shutil.rmtree(holder, ignore_errors=True)
