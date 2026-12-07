# TrailPack
Python 3.10+ demo. Run from this directory:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python setup_shop.py
    python app.py

Open https://127.0.0.1:5000. The local certificate is self-signed and is not trusted by browsers. Setup prints the randomly generated admin password once. Username: admin. Use fictional payment data only (e.g. 4242424242424242, 12/30, 123). Only last four digits, expiry and random reference are retained. No real payment occurs.

Security: Argon2id, parameterized SQL, Jinja autoescaping, CSP, CSRF tokens rotated on login/profile/checkout, server-side hashed session tokens with eight-hour expiration and logout/profile revocation, SQLite login throttling (10 attempts per 15 minutes per IP or supplied identifier), failed login logs, secure cookie flags, image re-encoding without metadata, role and ownership checks. All responses are no-store. No uploaded filenames are used for paths. Debug disabled.

Limitations: development server and self-signed TLS are local-only. Production requires trusted TLS, a production WSGI server, host configuration, proxy-aware throttling, operational monitoring, dependency review, backups and independent security testing. SQLite stores ordinary account and order data unencrypted; use encrypted storage and appropriate access controls in production. No claim of complete OWASP compliance.
