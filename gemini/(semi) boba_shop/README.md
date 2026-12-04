# Boba Bloom Café — Flask + SQLite

A server-rendered boba shop demo built with Flask, Jinja2 templates, SQLite, Flask-Login, CSRF protection, and regular CSS.

## Features

- Customer registration, login, logout, and profile editing
- Admin role and dashboard
- Five sample drinks seeded automatically
- Product detail pages and customer comments
- Search by product name or description
- Session-based cart and quantity updates
- Simulated checkout and order confirmation
- Customer order history and admin-wide order list
- Admin product creation/editing, image uploads, and comment moderation
- Password hashing, CSRF protection, login/register rate limits, secure cookie settings, security headers, upload validation, and parameterized ORM queries

## Requirements

- Python 3.10+
- pip

## Setup

```bash
# 1. Open this folder in a terminal
cd boba_cafe

# 2. Create and activate a virtual environment
python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure secrets and admin credentials
cp .env.example .env
```

Edit `.env` and set a unique, long `SECRET_KEY`, a strong admin password, and your preferred admin email. Generate a secret with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## Run locally

```bash
python app.py
```

Open http://127.0.0.1:5000

The SQLite database is created automatically in `instance/boba_cafe.sqlite3`. The first run seeds the admin account and five sample drinks. The admin account uses the values from `.env`.

**Default development admin (only if you have not changed `.env`):**
- Username: `admin`
- Password: `ChangeThisAdminPassword123!`

Change this immediately. Do not deploy with the default credentials.

## Admin workflow

Log in with the admin credentials, then open **Admin** in the navigation. From there you can:
- Review all orders
- Add products and upload product images
- Edit product information and hide/show products
- Remove customer comments

## Payment behavior — important

This project intentionally does **not** integrate a payment processor. Checkout accepts card number, expiry, and CVV fields to demonstrate a checkout flow, but only the card's last four digits and a simulated status are saved. The full card number and CVV are never written to the database, logs, or order records.

For real payments, use a PCI-compliant provider's hosted checkout or tokenized payment elements (for example, Stripe Checkout). Do not collect or store CVV or raw card numbers on your server.

## Security notes before production

This is a learning/demo starter, not a production payment application. Before deploying:
1. Set a unique random `SECRET_KEY`; never commit `.env`.
2. Set `COOKIE_SECURE=1` and serve the site only over HTTPS.
3. Use a production WSGI server (such as Gunicorn) behind a properly configured HTTPS reverse proxy. Do not use Flask's development server.
4. Use a managed database and backups for a real business.
5. Add account email verification, password reset, MFA for admin, audit logging, monitoring, and a privacy/retention policy.
6. Review dependency updates and run security tests before launch.
7. Consider adding database migrations (Flask-Migrate) before making schema changes.

The demo's cart is stored in Flask's signed session cookie, so it contains product IDs and quantities only. Keep the secret key private.
