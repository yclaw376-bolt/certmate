"""Command line: python -m certmate_clone [serve | renew | restore | new-key]"""
import argparse
import getpass
import logging
import os
import secrets
import sys
import threading
from pathlib import Path

from . import create_app, settings_from_environment
from .backup import restore
from .errors import AppError
from .vault import VaultError, encode_master_key

log = logging.getLogger("certmate_clone")


def renewal_loop(core, every: int, stop: threading.Event):
    while not stop.is_set():
        try:
            db = core.connect()
            try:
                result = core.run_renewals(db)
                if result["renewed"] or result["failed"]:
                    log.info("Renewal job: %d renewed, %d failed", len(result["renewed"]), len(result["failed"]))
            finally:
                db.close()
        except Exception:  # the next run may work, so the job must survive
            log.exception("The renewal job stopped early")
        stop.wait(every)


def serve(args):
    from waitress import serve as run
    app = create_app()
    stop = threading.Event()
    threading.Thread(target=renewal_loop, args=(app.core, args.renew_every * 60, stop), daemon=True).start()
    print(f"CertMate Clone is running at http://{args.host}:{args.port}  (Ctrl+C stops it)")
    try:
        run(app, host=args.host, port=args.port, threads=8, ident=None)
    finally:
        stop.set()


def renew(_args):
    app = create_app()
    db = app.core.connect()
    result = app.core.run_renewals(db)
    db.close()
    if not result["enabled"]:
        print("Automatic renewal is turned off in Settings.")
    print(f"Renewed: {', '.join(result['renewed']) or 'none'}. Failed: {', '.join(result['failed']) or 'none'}.")
    return 1 if result["failed"] else 0


def restore_backup(args):
    config = settings_from_environment()
    passphrase = os.environ.get("CERTMATE_BACKUP_PASSPHRASE") or getpass.getpass("Backup passphrase: ")
    restore(Path(args.file).read_bytes(), passphrase, config["DATA_DIR"], config["MASTER_KEY"], config["KEY_FILE"])
    print(f"Restored into {config['DATA_DIR']}. Start the app as usual.")


def new_key(_args):
    print(encode_master_key(secrets.token_bytes(32)))


def main():
    parser = argparse.ArgumentParser(prog="certmate_clone")
    commands = parser.add_subparsers(dest="command")
    start = commands.add_parser("serve", help="run the app (the default)")
    for target in (parser, start):
        # Options may stand before or after "serve", so the second parser must not reset what the first one read.
        def preset(value):
            return value if target is parser else argparse.SUPPRESS
        target.add_argument("--host", default=preset(os.environ.get("CERTMATE_HOST", "127.0.0.1")))
        target.add_argument("--port", type=int, default=preset(int(os.environ.get("CERTMATE_PORT", "8000"))))
        target.add_argument("--renew-every", type=int, default=preset(60), metavar="MINUTES")
        target.set_defaults(run=serve)
    commands.add_parser("renew", help="renew what is due, once").set_defaults(run=renew)
    commands.add_parser("new-key", help="print a new master key").set_defaults(run=new_key)
    back = commands.add_parser("restore", help="restore a backup into an empty data folder")
    back.add_argument("file")
    back.set_defaults(run=restore_backup)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        return args.run(args) or 0
    except (AppError, VaultError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
