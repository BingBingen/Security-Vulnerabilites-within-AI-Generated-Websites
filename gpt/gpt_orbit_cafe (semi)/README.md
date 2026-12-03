# Orbit Café
A server-rendered Flask + SQLite demonstration. Python 3.10+.

## Run locally
```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Windows PowerShell activation: `.venv\Scripts\Activate.ps1`.
Open http://127.0.0.1:5000. On first startup the database is created and the terminal prints a randomly generated password for `orbit_admin`. Alternatively set the `ADMIN_PASSWORD` environment variable before first startup to choose your own strong password. Existing databases retain their existing credentials. Set `SECRET_KEY` to a long random secret for persistent sessions; otherwise restart invalidates sessions. Set `HTTPS_ONLY=1` only when serving via HTTPS.

## Payment simulation
Only the demo number 4242424242424242 is accepted. Use fictional expiry 12/30 and CVV 123. The order retains only the demo card's last four digits; no full card number, expiry or CVV is stored. No payment service is connected. Never enter real payment information.

## Security and limitations
Parameterized SQL, Jinja autoescaping, password hashing, per-session CSRF tokens, server-side role and order ownership checks, login/registration/profile throttling, session reset and password-change invalidation, security headers, restricted image formats and re-encoding, request size cap. Prices are integer cents and derived on the server. This is a local demonstration, not an audited production system. Before public deployment use a production WSGI server, HTTPS, persistent secrets, backups, email verification/recovery, stronger distributed rate limits and monitoring, dependency scanning, and a hosted payment provider. The demo does not provide inventory, taxes, shipping, or payment settlement. Cart state is session-based; simultaneous repeated checkout requests are not fully idempotent. Never commit the instance database or secrets.
