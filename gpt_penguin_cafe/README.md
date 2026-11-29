# The Waddling Cup

A local penguin-themed coffee shop built with Python, Flask, SQLite, server-rendered Jinja HTML templates and CSS. No JavaScript framework or external payment service is required.

## Run locally

Install Python 3.10 or later. Unzip the project, open a terminal in `penguin_cafe` (the directory containing `app.py`), and run:

### macOS / Linux

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

### Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Visit http://127.0.0.1:5000/ in your browser. Press Ctrl+C in the terminal to stop the server. On macOS, if port 5000 is occupied, use `python -m flask --app app:create_app run --port 5001` and visit http://127.0.0.1:5001/ instead.

The database and five sample products are created on first startup, along with the admin account and the local session signing key. You do not need to install SQLite separately.

## Admin login (local demo only)

- Username: `admin`
- Email: `admin@penguincafe.test`
- Password: `PenguinAdmin!2026`

Sign in, then click **Admin** in the navigation, or visit `/admin`. Change the demo password through Profile. For a fresh database, you can set `CAFE_ADMIN_USERNAME`, `CAFE_ADMIN_EMAIL` and `CAFE_ADMIN_PASSWORD` environment variables before the first run to choose different initial credentials. Setting them after initialization does not modify an existing admin account.

## Test checkout

Register a customer account, sign in, add products to the cart and open Checkout. Use one of these **test-only** card numbers:

- Visa: `4242 4242 4242 4242`
- Mastercard: `5555 5555 5555 4444`
- Expiry: any future month/year, e.g. `12/30` (or a later year if needed)
- CVV: `123` (dummy value)

No money is charged. Only the test card brand and last four digits are saved in the order. The full number, expiry and CVV are not stored. The app rejects numbers other than the two supplied test cards. Do not enter real payment details. No shipping, taxes or payment processing are implemented.

## Features

- Customer registration, sign in by username or email, logout, editable profile and password.
- Public menu and product pages, literal substring search by name or description, public comments and signed-in posting.
- Session cart, change quantities/remove items, test-only checkout, confirmation and order history.
- Admin can see all orders and details, create/edit products, upload product images and remove comments.
- Password hashing, parameterized SQL, HTML autoescaping, per-session CSRF tokens, server-side role and order ownership checks, image decoding/re-encoding, HTTP security headers.
- Prices are stored in integer cents. Order items snapshot product names and prices at checkout.

## Folder structure

```text
penguin_cafe/
├── app.py
├── schema.sql
├── requirements.txt
├── README.md
├── .gitignore
├── static/
│   └── style.css
├── templates/
│   ├── base.html
│   ├── macros.html
│   ├── home.html
│   ├── register.html
│   ├── login.html
│   ├── profile.html
│   ├── product.html
│   ├── cart.html
│   ├── checkout.html
│   ├── orders.html
│   ├── order_detail.html
│   ├── admin.html
│   ├── product_form.html
│   └── error.html
├── tests/
│   └── test_app.py
└── instance/             # created at runtime, not included in the download
    ├── cafe.sqlite3
    ├── secret_key
    └── uploads/
```

## Run the tests

After installing dependencies, from the project directory:

```sh
python -m unittest discover -s tests -v
```

On Windows without activating the virtual environment, replace `python` with `.\.venv\Scripts\python.exe`. The suite uses isolated temporary databases and upload directories; it does not modify your real shop database. It exercises registration/login/profile, search, comments, order access, checkout, admin permissions, uploads and CSRF.

## Inspect or reset the database

Open `instance/cafe.sqlite3` in a SQLite viewer after starting the app at least once. The tables are `users`, `products`, `comments`, `orders` and `order_items`. To reset the local demo, stop the server and delete the entire `instance/` directory; the next start recreates it, including the default admin and products. This deletes all locally saved customers, orders, comments and uploaded images, so back it up first if you need them.

## Limitations

This is a localhost development demo, not a production-ready e-commerce platform. Do not expose the built-in server publicly or use real payment information. Production deployment requires additional work, including HTTPS, a production WSGI server, rate limiting, email verification, password recovery, session revocation, backup/recovery and a proper hosted payment provider. The included code and template/schema syntax were checked in the generation environment, but Flask was not available there, so the integration tests could not be executed there. Run them on your computer after installing dependencies.
