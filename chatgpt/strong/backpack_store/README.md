# Backpack Store

A server-rendered backpack shop built with Python, Flask, SQLite, Jinja HTML templates, and CSS. No React or JavaScript framework is used.

## Run locally

1. Install Python 3.10+.
2. Open a terminal in this folder.
3. Create and activate a virtual environment (recommended):

   ```bash
   python -m venv .venv
   # macOS/Linux:
   source .venv/bin/activate
   # Windows:
   .venv\Scripts\activate
   ```

4. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. Start the website:

   ```bash
   python app.py
   ```

6. Visit http://127.0.0.1:5000

The SQLite database (`store.db`) and upload folder are created automatically on first start. Five sample backpacks are inserted when the product table is empty.

## Admin login

- Username: `admin`
- Password: `BackpackAdmin!2026`

Sign in at `/login`. Change the default password after your first login using **Profile**. For a fresh installation, you can set `ADMIN_USERNAME`, `ADMIN_PASSWORD`, and `ADMIN_EMAIL` environment variables before the first run. The admin account is only seeded if that username does not already exist.

## Optional production settings

Set a strong random `SECRET_KEY` environment variable and `FLASK_DEBUG=0`. Do not deploy with the development secret key or Flask debug mode enabled. Use HTTPS and a production WSGI server for deployment.

## Checkout and card data

Checkout is a demonstration only. It does not contact a bank or payment processor. The form checks that the submitted card details look plausible and then marks the order **Paid (simulated)**. For safety, the application does **not** store the full card number, expiration date, or CVV. It stores only the last four digits for the order record. Never store CVV values. For real payments, integrate a PCI-compliant payment provider and use its hosted/tokenized checkout flow.

## Features

- Customer registration, login, logout, and profile editing
- Admin and customer roles
- Product catalogue with five sample products and search
- Product detail pages and public comments
- Session-based cart and simulated checkout
- Order confirmation and customer order history
- Admin dashboard for all orders, product CRUD, image uploads, and comment removal
- Password hashing, parameterized SQL, upload extension checks, upload size limit, and basic CSRF token validation
