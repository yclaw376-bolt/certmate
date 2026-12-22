"""CertMate Clone: a small, self-hosted TLS certificate manager with its own private CA."""
import os
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request

from .errors import AppError

__version__ = "1.0.0"
HOME = Path(__file__).resolve().parent.parent

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


def settings_from_environment() -> dict:
    env = os.environ
    return {
        "DATA_DIR": Path(env.get("CERTMATE_DATA_DIR") or HOME / "data"),
        "MASTER_KEY": env.get("CERTMATE_MASTER_KEY") or None,
        "KEY_FILE": env.get("CERTMATE_KEY_FILE") or None,
        "COOKIE_SECURE": env.get("CERTMATE_COOKIE_SECURE", "") in ("1", "true", "yes"),
    }


def create_app(**overrides) -> Flask:
    from . import api, auth, pages
    from .core import Core
    from .vault import VaultError

    app = Flask(__name__)
    app.config.update(settings_from_environment(), MAX_CONTENT_LENGTH=1024 * 1024, PREVIEW=False,
                      PROBE_TIMEOUT=4.0, DEPLOY_PORT=443, WEBHOOK_WAIT=False)
    app.config.update(overrides)
    app.json.sort_keys = False
    app.core = Core(app.config["DATA_DIR"], app.config["MASTER_KEY"], app.config["KEY_FILE"],
                    app.config["PROBE_TIMEOUT"], app.config["DEPLOY_PORT"], app.config["WEBHOOK_WAIT"])

    @app.before_request
    def begin():
        g.user = g.via = None
        if request.endpoint == "static":
            return None
        g.db = app.core.connect()
        if request.endpoint == "pages.health":
            return None
        if not g.db.execute("SELECT 1 FROM users LIMIT 1").fetchone() and request.endpoint != "pages.setup":
            if request.path.startswith("/api/"):
                raise AppError("Create the administrator on the first-run page first.", 503, "setup_required")
            return pages.to_setup()
        auth.identify()
        if request.path.startswith("/api/") and not g.user:
            raise AppError("Sign in, or send an API key.", 401, "unauthorized")
        auth.check_csrf()
        return None

    @app.after_request
    def finish(response):
        if g.get("new_visitor"):
            auth.set_cookie(response, auth.VISITOR_COOKIE, g.new_visitor)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.teardown_request
    def end(_error):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def failed(message, status, code):
        if request.path.startswith("/api/"):
            return jsonify(error=message, code=code), status
        return render_template("error.html", message=message, status=status), status

    @app.errorhandler(AppError)
    def app_error(error):
        return failed(error.message, error.status, error.code)

    @app.errorhandler(VaultError)
    def vault_error(error):
        app.logger.error("Vault: %s", error)
        return failed(str(error), 500, "vault")

    @app.errorhandler(404)
    def missing(_error):
        return failed("There is nothing at this address.", 404, "not_found")

    @app.errorhandler(405)
    def wrong_method(_error):
        return failed("This address doesn't accept that kind of request.", 405, "method_not_allowed")

    @app.errorhandler(413)
    def too_big(_error):
        return failed("That's too much data.", 413, "too_large")

    @app.errorhandler(500)
    def broken(_error):
        return failed("Something went wrong here. The server's own log says more.", 500, "server_error")

    app.register_blueprint(api.bp)
    app.register_blueprint(pages.bp)
    pages.register_helpers(app)
    return app
