# CertMate Clone

A small, self-hosted manager for TLS certificates. It has its own private certificate authority (CA), tells you what is
about to expire, renews certificates by itself and keeps a tamper-evident activity log. It uses Python, Flask, the
`cryptography` library and SQLite. Every page, font and icon is served from this folder; nothing comes from a CDN.

## Run it

You need Python 3.12.

Windows (PowerShell):

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m certmate_clone
```

macOS or Linux:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m certmate_clone
```

In the commands below, `python` means that same Python inside `.venv`.

Open <http://127.0.0.1:8000>. The first page creates the administrator and, at the same time, the private CA. Until
then, anyone who can reach the address can claim the app, so do this before you make it reachable for others.
Ctrl+C stops the app.

Browsers and devices trust the certificates only after you install the CA certificate on them. Download it from the
**CA** tab on the Dashboard.

## Settings outside the app

| Environment variable | Meaning | Default |
| --- | --- | --- |
| `CERTMATE_HOST`, `CERTMATE_PORT` | Where it listens (or `--host`, `--port`) | `127.0.0.1`, `8000` |
| `CERTMATE_DATA_DIR` | Database and encrypted keys | `data` in this folder |
| `CERTMATE_MASTER_KEY` | The key that encrypts the private keys | not set: a key file is used |
| `CERTMATE_KEY_FILE` | Where the key file is | `master.key` in the data folder |
| `CERTMATE_COOKIE_SECURE` | `1` when people reach the app over HTTPS | off |

**Master key.** Private keys are stored encrypted (AES-256-GCM). Without `CERTMATE_MASTER_KEY`, the first start makes a
key file that only your account may read. For better separation, keep the key elsewhere: `python -m certmate_clone new-key`
prints a new one to put in `CERTMATE_MASTER_KEY` before the first run. If you lose the master key, the private keys are
lost too, unless you have a backup.

**Other machines.** The app speaks plain HTTP and listens only on this machine. To share it, put a reverse proxy with
HTTPS in front and set `CERTMATE_COOKIE_SECURE=1`. The app doesn't read forwarded addresses, so behind a proxy the
sign-in limit counts everybody as one address.

## What it does

- **Certificates**: create (DNS names and IP addresses; RSA 2048/3072/4096 or ECDSA P-256/P-384), search, filter, renew,
  revoke, delete, and download the certificate, chain, full chain or private key.
- **Renewal**: an hourly job, while the app runs, renews what is due and has auto-renew on. Change the interval with
  `--renew-every MINUTES`, or run `python -m certmate_clone renew` once from a scheduler. Renewing makes a new private
  key. The app doesn't copy files to your servers, so install the new ones yourself.
- **When it's due**: at the threshold in Settings (30 days by default). A certificate that lives less than twice the
  threshold renews with a third of its lifetime left.
- **Inventory**: what was issued here, plus what a server shows when you probe its host and port.
- **Notifications**: made from the expiry dates, with snooze, and an optional webhook.
- **Activity log**: entries can only be added, each is chained to the one before, and **Verify** checks them all.
- **Roles**: a viewer looks; an operator also manages certificates and downloads private keys; an admin also manages
  settings, users, API keys and backups.

## API

The API lives under `/api` and takes the same session or an API key from Settings. The app describes every address at
`/redoc`, and `/health` answers without signing in.

```sh
curl -H "Authorization: Bearer cmc_YOUR_KEY" http://127.0.0.1:8000/api/certificates
```

## Backup and restore

An admin downloads the backup in **Settings, Backup**. It holds the database, all private keys and the master key,
encrypted with your passphrase. Nobody can open it without that passphrase.

To restore, stop the app, point `CERTMATE_DATA_DIR` at an empty folder and run:

```sh
python -m certmate_clone restore path/to/backup-file
```

It asks for the passphrase (or reads `CERTMATE_BACKUP_PASSPHRASE`) and never overwrites existing data.

## Tests

```sh
python -m pytest
```

They use temporary folders and need no internet: a guard in `tests/conftest.py` fails any test that tries to leave this
machine. The full run takes a few minutes, mostly for password hashing and RSA keys.

## Still preview of the pages

With Node.js 18 or newer:

```sh
npm install
npm run build
```

This writes the pages with sample data to `dist`. Serve that folder with any static web server, for example
`npx serve dist`. It's only a picture of the pages: there is no server behind it, and buttons that need one say so.
Use the Python app above for real work.

## Limits

- **No public CAs.** Getting certificates from Let's Encrypt or others (ACME) through DNS providers isn't included. The
  Settings and Help pages say so too.
- **Revocation** is published as a list (CRL) that you download from the CA tab. Devices don't check it by themselves.
- **The activity log** shows changes made to the database file. Someone who has both that file and the master key could
  rebuild the whole log, and restoring an older copy of the whole data folder looks intact.
- **One process.** Don't start two copies on the same data folder.
- **Forgotten administrator password.** There is no reset by email. Another admin can set a new password; without one,
  the account can't be recovered. A second admin account is a good idea.

## Credits

Fonts: [Inter](https://rsms.me/inter/) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/), both under the SIL Open
Font License 1.1; the licences are in `certmate_clone/static/fonts`. Icons:
[Font Awesome Free](https://fontawesome.com/license/free), CC BY 4.0. The logo was drawn for this app.
