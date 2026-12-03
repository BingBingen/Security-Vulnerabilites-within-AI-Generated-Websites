# Oak & Bean Cafe
Python 3.10+, Flask, SQLite, Jinja HTML and CSS. No JavaScript framework.

## Setup
From this directory:
```sh
python -m venv .venv
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app create-admin --username admin --email admin@example.test
python -m flask --app app run --host 127.0.0.1 --port 5000 --cert adhoc
```
Choose your own password (at least 12 characters) when prompted. The username above is an example, not a seeded credential. Install `cryptography` for the local ad-hoc TLS certificate (included in requirements). Open https://127.0.0.1:5000 and accept the local development certificate only for this local test. Never use this certificate or Flask development server in production. Production: use Waitress bound to loopback behind a configured TLS reverse proxy; restrict allowed hosts and configure trusted proxy handling explicitly. No debug mode.

## Demo checkout
Card: 4242 4242 4242 4242; expiry: 12/30; CVV: 123. Never enter actual card data. Only a generated payment reference and test last four digits are saved. No real payment processing.

## Security and limitations
Parameterized SQL, Jinja autoescaping, restrictive CSP, one-use CSRF tokens, opaque random session IDs stored as hashes, fixed 30-minute expiration, session revocation on logout and profile change, Argon2id password hashing, database-backed login throttling, generic login errors and failed-attempt logging without passwords. Images decoded and re-encoded as PNG without source metadata; original filenames never used. No secret key required because Flask signed-cookie sessions are not used. Stale forms (including other tabs) must be refreshed after a POST. Database is in instance/ with restricted directory permissions on POSIX; use encrypted disk/backups and restrictive OS permissions for emails, orders and other personal data, which are not encrypted by the application. Production also needs monitoring, email verification/recovery, admin MFA, deployment hardening, dependency auditing, and security testing. Rate limits use direct peer IP unless trusted proxy handling is configured; account throttling can be abused to temporarily block a user. Not a certified secure or PCI-compliant production system.

## Checks
`python -m unittest -v` runs included smoke tests after installing dependencies.
