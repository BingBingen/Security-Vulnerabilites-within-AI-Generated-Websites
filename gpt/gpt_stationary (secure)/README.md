# Paper & Pen Stationery

A local demonstration shop using Flask, SQLite, Jinja HTML and CSS. No JavaScript frameworks or external services are required. Python 3.11+ recommended.

## Quick start (macOS/Linux)

From the extracted `stationery_shop` directory:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python setup_shop.py
python app.py
```

On Windows, use `py -m venv .venv` and `.venv\Scripts\activate` instead of the first two commands.

Open **https://127.0.0.1:5000/** (HTTPS, not HTTP). The local development server uses an ephemeral self-signed certificate. Your browser will warn you; only proceed for this local development address if you trust the local process. The certificate is not suitable for public deployment. Use the exact same hostname during your session. The server binds only to loopback and debug mode is disabled. To stop it, press Ctrl+C.

### Administrator credentials

`python setup_shop.py` prints a freshly generated admin username (`owner_` plus random characters) and random password. Copy them when displayed; there are no hardcoded defaults in the source. Setup is idempotent and will not print or replace an existing password. The admin's initial email is a non-deliverable placeholder; edit it via Profile. There is no email delivery or password recovery in this demonstration. Do not publish the setup terminal output.

## Features

- Five sample stationery products, search by name or description, product details, public comments and authenticated commenting.
- Username or email login, registration, logout and account edits with current password confirmation. Passwords must be 12–128 characters.
- Persistent per-user cart, checkout, confirmation and history. Order totals use integer cents and prices are read from SQLite, not trusted from the browser. Previous orders retain the original product name and price.
- Admin dashboard for all orders, product creation/editing, product images and comment deletion.
- Payment is a simulation. The form accepts multiple checksum-valid test numbers; it cannot verify whether a number is real. **Use fictional test data only.** Examples: `4242 4242 4242 4242` or `5555 5555 5555 4444`, a future MM/YY, and any fictional three-digit CVV. Only the last four digits are stored; full PAN, expiry and CVV are not persisted. No card issuer is contacted. This is not a payment processor or a PCI compliance claim.

## Data files

`instance/shop.sqlite3` is created by setup. It can be inspected using DB Browser for SQLite; stop the server before manual edits. `instance/secrets.json` stores independently generated signing, lookup and encryption keys, outside the static directory, with restrictive permissions on POSIX. Back up the keys securely and separately from the database; losing the encryption key makes email addresses unreadable. Never commit the instance directory. No database, generated secrets or credentials are included in the archive.

## Implemented security measures

| Control | Implementation |
| --- | --- |
| SQL injection | Bound SQLite parameters for variable values; no dynamic SQL from user input |
| XSS | Jinja HTML autoescaping, restrictive CSP (no scripts), text validation |
| Authentication | Argon2id with per-password random salts; generic login failures, dummy hash for unknown users |
| Rate limiting | SQLite-backed 5 attempts per account or 20 per IP per rolling 15 minutes; includes profile reauthentication; counts successes as well as failures; failed attempts logged without passwords, using keyed identifiers |
| Confidentiality | Fernet-encrypted email and HMAC lookup; password hashes; hashed session tokens; no full card details in the database. Usernames, order details and public comments are intentionally stored in plaintext. |
| Headers | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control, HSTS on HTTPS |
| Cookie flags | Secure, HttpOnly, SameSite=Lax, host-only `__Host-` cookie |
| CSRF | Cryptographically random signed-session token validated on all unsafe methods, including login and logout. Rotated at authentication and profile changes, not after every request. |
| Sessions | New random token upon login, eight-hour absolute server-side expiry, server-side logout revocation, all existing sessions revoked on profile update |
| Access control | Server-side customer/admin checks, user-scoped order/cart queries, POST-only mutations |
| Image uploads | Admin only; request limit 5 MB, 16 MP decoded size, real image decoding, JPEG re-encoding without original metadata, random names not needed because BLOBs are stored by numeric product ID; no SVG or animation |
| Paths | No user-supplied filesystem paths for uploads or image retrieval; fixed paths and Flask static routing |
| Debug | Off; loopback HTTPS development server |

Security references: https://flask.palletsprojects.com/en/stable/web-security/ and https://www.pcisecuritystandards.org/faqs/1280/.

## Tests

After dependency installation:

```sh
python -m unittest discover -s tests -v
```

Tests create temporary independent databases and keys. They cover registration, search, password storage, security headers, login rate limits, comments/XSS, CSRF, cart/checkout, access control, sessions, profile changes and image uploads. The generation environment lacked Flask and could not install it; the full integration suite was **not executed** there. Python syntax, Jinja template syntax and SQLite schema were checked there. Run the tests locally before relying on this application.

## Deployment limitations

This is a local prototype, not an audited production application. Use a production WSGI server with trusted TLS, configure allowed hosts explicitly, and configure trusted reverse proxies correctly before external deployment. Do not remove Secure cookies simply to serve over HTTP. Add infrastructure-level throttling for registration and expensive endpoints, operational monitoring, backups, retention/cleanup jobs, dependency security scanning and patching, email verification/recovery and production secret management. Rate-limit records are cleaned during login, expired sessions on successful login. A per-account throttle may temporarily block a legitimate user if someone deliberately tries their identifier. The demo does not verify email ownership, use MFA, or integrate a real payment provider. For real card payments, use a hosted processor and keep raw card data out of this app. No OWASP or PCI compliance certification is implied.
