"""Sends events to the webhook address chosen in Settings."""
import json
import logging
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import clock
from .db import get_setting
from .errors import AppError

log = logging.getLogger("certmate_clone")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def check_url(url: str) -> str:
    url = url.strip()
    try:
        parts = urlsplit(url)
        good = parts.scheme in ("http", "https") and parts.hostname and (parts.port or 1) and len(url) <= 2000
    except ValueError:
        good = False
    if not good or any(c.isspace() for c in url):
        raise AppError("The webhook address must be a full http:// or https:// address.")
    return url


def saved_url(db, vault) -> str:
    sealed = get_setting(db, "webhook_url_sealed")
    return vault.unseal(bytes.fromhex(sealed), "webhook").decode() if sealed else ""


def host_of(url: str) -> str:
    return urlsplit(url).hostname or "" if url else ""


def post(url: str, event: str, data: dict) -> None:
    body = json.dumps({"event": event, "sent_at": clock.now(), "data": data}).encode()
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "CertMate-Clone"})
    try:
        with _opener.open(request, timeout=5) as answer:
            answer.read(1024)
    except urllib.error.HTTPError as error:
        raise AppError(f"The webhook answered with an error: HTTP {error.code}.", 502, "webhook_failed") from None
    except (OSError, ValueError) as error:
        reason = getattr(error, "reason", error)
        raise AppError(f"The webhook couldn't be reached: {type(reason).__name__}.", 502, "webhook_failed") from None


def notify(db, vault, event: str, data: dict, wait: bool = False) -> None:
    """Best effort, off the request's own thread: a slow webhook never blocks a certificate."""
    url = saved_url(db, vault)
    if not url:
        return

    def run():
        try:
            post(url, event, data)
        except AppError as error:
            log.warning("Webhook event %s was not delivered: %s", event, error.message)

    if wait:
        run()
    else:
        threading.Thread(target=run, daemon=True).start()
