# Jade Garden — Chinese restaurant demo

A Python 3.10+ Flask / SQLite application with server-rendered Jinja HTML and CSS. No JavaScript or external payment service. Sample menu items use a decorative placeholder until an administrator uploads photographs.

## Run locally (macOS / Linux)

```sh
cd jade_restaurant
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app run --host 127.0.0.1
```

Open http://127.0.0.1:5000/ . On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` instead. If the port is in use, append `--port 5001` to the run command.

### Administrator credentials

`init-db` creates an administrator named **admin** with a cryptographically random password printed once to your terminal. Save it securely. The initial placeholder email is `admin@example.invalid`; use Profile to replace the email and password. Re-running initialization preserves existing data and credentials. Do not commit or publish credentials, instance files or terminal transcripts. Register customer accounts via the website. Public registration cannot assign admin privileges.

### Demo checkout

Use only the published dummy values: card `4242 4242 4242 4242`, expiry `12/99`, CVV `123`. No real payments are accepted. Only a synthetic transaction reference and the fixed test card's last four digits are persisted. No full card number, expiry or CVV is saved or intentionally logged. Do not enter real card data. Replace the entire demo flow with a payment provider's hosted checkout before accepting real payments. See https://www.pcisecuritystandards.org/faqs/1280/.

## Project files

- `app.py`: app factory, initialization, authentication, routes, validation and security controls.
- `schema.sql`: users, sessions, products, comments, carts, orders, order items and rate limits.
- `templates/`: all thirteen server-rendered pages and shared layout.
- `static/style.css`: responsive restaurant design.
- `tests/test_app.py`: automated integration/security regression tests.
- `requirements.txt`, `requirements-dev.txt`: dependencies; compatible version ranges, not a reproducible lockfile.
- `.gitignore`: excludes generated credentials, databases and environment files.

SQLite data and the automatically generated local session-signing key live in `instance/`. SQLite stores monetary amounts in integer cents. Order items preserve prices and names at purchase time; the checkout uses a signed cart quote and atomic database transaction. Product images are resized, re-encoded as JPEG and stored in SQLite (no user-supplied file paths).

## Security controls and limitations

- Passwords use Werkzeug scrypt with unique salts (`N=32768, r=8, p=3`). Current password is required for profile changes. No default password in source.
- Signed cookies, server-side revocable session records, random CSRF tokens on all POST forms, eight-hour expiry, HttpOnly and SameSite=Lax. Secure cookies and HSTS when `APP_ENV=production`.
- Role checks on admin and customer routes; order access scoped by account; logout and profile changes revoke old sessions.
- Parameterized SQL, input bounds, escaped Jinja HTML, restrictive CSP without inline scripts, frame blocking, no-store for private HTML.
- Uploads accepted only from admins; byte/pixel/frame limits, real image decoding and JPEG re-encoding remove original names and metadata. No SVG or HTML upload.
- Persistent fixed-window IP/account throttles for login and registration, plus account throttles for comments, checkout and profile changes. Limits are basic abuse mitigation, not a distributed DoS solution. Behind a reverse proxy, the IP limit is shared unless a correctly configured trusted proxy integration is added.
- Email addresses are syntax-checked but not verified; no email delivery, password-reset or MFA workflow. Initial admin password recovery requires a local maintenance procedure. For public use add MFA, verified email and secure recovery; audit logging, monitoring, backups and dependency scanning; assess privacy and accessibility; add pagination and operational limits. Tax, delivery and pickup scheduling are outside the requested scope. Demo orders are not paid orders.
- This is a security-conscious starter project, not a guarantee of OWASP compliance or a completed security audit. Do not expose the Flask development server publicly.

## Production configuration (only after further review)

Use HTTPS at a properly configured reverse proxy with a WSGI server. Keep SQLite and keys outside the public web root, restrict their filesystem permissions, and keep debug mode disabled. Example for a local-only backend behind an HTTPS proxy (replace the hostname):

```sh
export APP_ENV=production
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export TRUSTED_HOSTS=restaurant.example.com
python -m flask --app app init-db
waitress-serve --listen=127.0.0.1:8000 --call app:create_app
```

Persist the same random secret securely across restarts rather than regenerating it on each launch. Configure the proxy to preserve the allowed Host and redirect HTTP to HTTPS. The backend must not be directly public. Use a non-root dedicated service account. No request-body logging or third-party tracking on checkout. Install security updates and test before deploying.

## Tests

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use temporary databases and Flask's test client; they check registration, role enforcement, CSRF, stored XSS escaping, search, checkout, order isolation, price changes, session revocation, uploads, and moderation. They do not replace an independent security review. The creation environment did not have Flask installed and network installation failed, so the integration suite has not been executed there. Python syntax, template syntax and SQLite schema checks were performed separately.
