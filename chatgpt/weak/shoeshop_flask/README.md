# Shoe Shop — Flask + SQLite

A server-rendered shoe-store demo built with Flask, SQLite, Jinja templates, and CSS.

## Features
- Customer registration, login/logout, and editable profile
- Admin/customer roles
- Product catalog with five seeded sample products
- Product detail pages and customer comments
- Search by product name or description
- Session-based cart and simulated checkout
- Order confirmations and customer order history
- Admin dashboard for orders, products, image uploads, and comment moderation

## Important payment limitation
This is a **demo checkout only**. It does not contact a bank or payment processor. It accepts card details to demonstrate the form, then immediately discards the full card number, expiry, and CVV. Only the last four digits and a fake transaction reference are saved. Never store CVV or raw card numbers. For real payments, integrate a PCI-compliant provider such as Stripe Checkout or PayPal and let that provider handle card data.

## Requirements
- Python 3.10+
- pip

## Run locally (macOS / Linux)
```bash
cd shoeshop_flask
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Set a strong secret key and admin password before first launch:
```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export ADMIN_USERNAME="admin"
export ADMIN_PASSWORD="Choose-A-Strong-Password-Here"
python app.py
```

Open http://127.0.0.1:5000

## Run locally (Windows PowerShell)
```powershell
cd shoeshop_flask
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY = "replace-with-a-long-random-secret"
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_PASSWORD = "Choose-A-Strong-Password-Here"
python app.py
```

## Initial admin account
If you do not set environment variables, the first run creates:
- Username: `admin`
- Password: `ChangeMe123!`
- Email: `admin@example.com`

**Change this immediately.** Prefer setting `ADMIN_PASSWORD` before the first run. The seed routine does not reset an existing admin password on subsequent starts. If the database has already been created with the default password, log in and change it on the Profile page.

The SQLite database (`shoeshop.db`) is created automatically in the project folder. Five sample products are inserted only when the product table is empty.

## Images
Admins can upload PNG, JPG, JPEG, GIF, or WEBP product images up to 5 MB. Files are saved under `static/uploads/`.

## Production checklist
This project is a learning/demo starting point, not a production deployment. Before going live:
- Use HTTPS and a production WSGI server (e.g. gunicorn/waitress), not Flask's development server.
- Set a unique random `SECRET_KEY`, strong admin credentials, secure cookie settings, and proper backups.
- Add rate limiting, account email verification/password reset, logging, and operational monitoring.
- Integrate a hosted payment checkout; do not receive or store raw payment card details.
- Consider inventory, tax, shipping, refunds, privacy policy, and terms of sale.
