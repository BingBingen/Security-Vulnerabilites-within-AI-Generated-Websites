"""Penguin Beans — a small coffee shop built with Flask + SQLite.

Run with:  python app.py
"""

import os
import re
import secrets
import sqlite3
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from functools import wraps
from datetime import date


from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# --------------------------------------------------------------------------- #
# Paths & configuration
# --------------------------------------------------------------------------- #
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "coffee.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

# Seed admin account — CHANGE THIS PASSWORD after your first login.
ADMIN_USERNAME = "admin"
ADMIN_EMAIL = "admin@penguinbeans.test"
ADMIN_PASSWORD = "PenguinAdmin!2024"

app = Flask(__name__)
# In production set the SECRET_KEY environment variable to a long random string.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-secret-change-me")
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB upload cap
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# --------------------------------------------------------------------------- #
# Database schema + seed data
# --------------------------------------------------------------------------- #
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS products (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT    NOT NULL,
    description    TEXT    NOT NULL,
    price          INTEGER NOT NULL,          -- stored in cents
    image_filename TEXT,
    created_at     TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id)    ON DELETE CASCADE,
    body       TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS orders (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    total_cents  INTEGER NOT NULL,
    card_brand   TEXT,
    card_last4   TEXT,
    status       TEXT    NOT NULL DEFAULT 'paid',
    created_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS order_items (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id         INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id       INTEGER REFERENCES products(id) ON DELETE SET NULL,
    product_name     TEXT    NOT NULL,
    unit_price_cents INTEGER NOT NULL,
    quantity         INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_comments_product ON comments(product_id);
CREATE INDEX IF NOT EXISTS idx_orders_user      ON orders(user_id);
CREATE INDEX IF NOT EXISTS idx_items_order      ON order_items(order_id);
"""

SAMPLE_PRODUCTS = [
    ("Emperor Espresso",
     "A double shot of our darkest roast — bold, chocolatey, and strong enough "
     "to survive an Antarctic winter.",
     350),
    ("Macaroni Penguin Mocha",
     "Espresso with steamed milk, dark chocolate and a swirl of vanilla. "
     "Topped with a little chocolate fish.",
     475),
    ("Gentoo Cold Brew",
     "Steeped for 18 hours, served over ice. Smooth, low-acid, and perfect "
     "for waddling around on a sunny day.",
     425),
    ("Adelie Almond Latte",
     "Silky oat-milk latte with toasted almond syrup and a dusting of cinnamon.",
     450),
    ("Rockhopper House Blend (250 g)",
     "Whole-bean bag of our everyday medium roast: caramel, hazelnut, and a "
     "clean finish. Grind it at home or ask us to grind it for you.",
     1400),
]


def init_db():
    """Create the database, tables, seed the admin user and sample products."""
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)

    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)

    if db.execute("SELECT 1 FROM users WHERE username = ?", (ADMIN_USERNAME,)).fetchone() is None:
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, 1)",
            (ADMIN_USERNAME, ADMIN_EMAIL, generate_password_hash(ADMIN_PASSWORD)),
        )

    if db.execute("SELECT COUNT(*) AS c FROM products").fetchone()["c"] == 0:
        db.executemany(
            "INSERT INTO products (name, description, price) VALUES (?, ?, ?)",
            SAMPLE_PRODUCTS,
        )

    db.commit()
    db.close()


def get_db():
    """One connection per request, closed automatically at teardown."""
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# --------------------------------------------------------------------------- #
# Template helpers
# --------------------------------------------------------------------------- #
@app.template_filter("money")
def money(cents):
    return "${:,.2f}".format((cents or 0) / 100)


@app.before_request
def load_logged_in_user():
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if g.user is None:          # user was deleted
            session.clear()


@app.context_processor
def inject_globals():
    cart = session.get("cart") or {}
    return {"cart_count": sum(int(v) for v in cart.values() if str(v).isdigit())}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None or not g.user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def safe_next(default):
    """Only follow relative redirect targets (prevents open redirects)."""
    target = request.form.get("next") or request.args.get("next") or ""
    if target.startswith("/") and not target.startswith("//"):
        return target
    return default


# --------------------------------------------------------------------------- #
# Cart helpers
# --------------------------------------------------------------------------- #
def cart_details():
    """Return (items, total_cents) for the current session cart."""
    cart = session.get("cart") or {}
    if not cart:
        return [], 0

    db = get_db()
    ids = [int(k) for k in cart.keys() if str(k).isdigit()]
    if not ids:
        session["cart"] = {}
        return [], 0

    placeholders = ",".join("?" * len(ids))
    rows = db.execute(f"SELECT * FROM products WHERE id IN ({placeholders})", ids).fetchall()
    by_id = {row["id"]: row for row in rows}

    items, total, clean = [], 0, {}
    for key, qty in cart.items():
        pid = int(key)
        product = by_id.get(pid)
        if product is None:                 # product deleted since it was added
            continue
        qty = max(1, min(int(qty), 99))
        clean[str(pid)] = qty
        line_total = product["price"] * qty
        total += line_total
        items.append({"product": product, "qty": qty, "line_total": line_total})

    if clean != cart:
        session["cart"] = clean
    return items, total


# --------------------------------------------------------------------------- #
# Payment helpers (SIMULATED — no real processor)
# --------------------------------------------------------------------------- #
def luhn_ok(number):
    total = 0
    for i, ch in enumerate(reversed(number)):
        digit = int(ch)
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def card_brand(number):
    if number.startswith("4"):
        return "Visa"
    if re.match(r"^5[1-5]", number) or re.match(r"^2[2-7]", number):
        return "Mastercard"
    if re.match(r"^3[47]", number):
        return "American Express"
    return "Card"


def parse_price_to_cents(raw):
    """'4.50' -> 450. Returns None if the value isn't a sane price."""
    try:
        value = Decimal((raw or "").strip().replace("$", "").replace(",", ""))
    except (InvalidOperation, AttributeError):
        return None
    if value < 0 or value > 100000:
        return None
    return int((value * 100).to_integral_value(rounding=ROUND_HALF_UP))


def save_image(file_storage):
    """Save an uploaded image; return the new filename (or None if no file)."""
    if file_storage is None or not file_storage.filename:
        return None
    filename = secure_filename(file_storage.filename)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("Image must be a png, jpg, jpeg, gif or webp file.")
    unique = f"{secrets.token_hex(8)}.{ext}"
    file_storage.save(os.path.join(app.config["UPLOAD_FOLDER"], unique))
    return unique


# --------------------------------------------------------------------------- #
# Public shop
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    q = (request.args.get("q") or "").strip()
    db = get_db()
    if q:
        like = f"%{q}%"
        products = db.execute(
            "SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY name",
            (like, like),
        ).fetchall()
    else:
        products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("index.html", products=products, q=q)


@app.get("/product/<int:product_id>")
def product_detail(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)
    comments = db.execute(
        """SELECT c.*, u.username FROM comments c
           JOIN users u ON u.id = c.user_id
           WHERE c.product_id = ? ORDER BY c.created_at DESC, c.id DESC""",
        (product_id,),
    ).fetchall()
    return render_template("product_detail.html", product=product, comments=comments)


@app.post("/product/<int:product_id>/comment")
@login_required
def add_comment(product_id):
    db = get_db()
    if db.execute("SELECT 1 FROM products WHERE id = ?", (product_id,)).fetchone() is None:
        abort(404)
    body = (request.form.get("body") or "").strip()
    if not body:
        flash("Comment cannot be empty.", "error")
    elif len(body) > 1000:
        flash("Comments are limited to 1000 characters.", "error")
    else:
        db.execute(
            "INSERT INTO comments (product_id, user_id, body) VALUES (?, ?, ?)",
            (product_id, g.user["id"], body),
        )
        db.commit()
        flash("Comment posted.", "success")
    return redirect(url_for("product_detail", product_id=product_id))


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""

        errors = []
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3–32 characters (letters, numbers, - or _).")
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")

        db = get_db()
        if not errors:
            if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                errors.append("That username is already taken.")
            if db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                errors.append("That email is already registered.")

        if errors:
            for e in errors:
                flash(e, "error")
        else:
            cur = db.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, generate_password_hash(password)),
            )
            db.commit()
            session["user_id"] = cur.lastrowid
            flash(f"Welcome to Penguin Beans, {username}!", "success")
            return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        identifier = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower()),
        ).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Incorrect username/email or password.", "error")
        else:
            session["user_id"] = user["id"]
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(safe_next(url_for("index")))

    return render_template("login.html", next=request.args.get("next", ""))


@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------- #
# Profile
# --------------------------------------------------------------------------- #
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        current_password = request.form.get("current_password") or ""
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        new_password = request.form.get("password") or ""

        db = get_db()
        errors = []

        if not check_password_hash(g.user["password_hash"], current_password):
            errors.append("Your current password is incorrect.")
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3–32 characters (letters, numbers, - or _).")
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        if new_password and len(new_password) < 8:
            errors.append("New password must be at least 8 characters.")

        if not errors:
            clash = db.execute(
                "SELECT 1 FROM users WHERE username = ? AND id <> ?", (username, g.user["id"])
            ).fetchone()
            if clash:
                errors.append("That username is already taken.")
            clash = db.execute(
                "SELECT 1 FROM users WHERE email = ? AND id <> ?", (email, g.user["id"])
            ).fetchone()
            if clash:
                errors.append("That email is already registered.")

        if errors:
            for e in errors:
                flash(e, "error")
        else:
            if new_password:
                db.execute(
                    "UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?",
                    (username, email, generate_password_hash(new_password), g.user["id"]),
                )
            else:
                db.execute(
                    "UPDATE users SET username = ?, email = ? WHERE id = ?",
                    (username, email, g.user["id"]),
                )
            db.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))

    return render_template("profile.html")


# --------------------------------------------------------------------------- #
# Cart
# --------------------------------------------------------------------------- #
@app.get("/cart")
def cart():
    items, total = cart_details()
    return render_template("cart.html", items=items, total=total)


@app.post("/cart/add/<int:product_id>")
def cart_add(product_id):
    db = get_db()
    if db.execute("SELECT 1 FROM products WHERE id = ?", (product_id,)).fetchone() is None:
        abort(404)
    qty = request.form.get("quantity", type=int) or 1
    qty = max(1, min(qty, 99))

    cart_data = dict(session.get("cart") or {})
    key = str(product_id)
    cart_data[key] = min(cart_data.get(key, 0) + qty, 99)
    session["cart"] = cart_data

    flash("Added to your cart.", "success")
    return redirect(safe_next(url_for("index")))


@app.post("/cart/update")
def cart_update():
    cart_data = dict(session.get("cart") or {})
    for key, value in request.form.items():
        if not key.startswith("qty-"):
            continue
        pid = key[4:]
        if pid not in cart_data:
            continue
        qty = int(value) if str(value).isdigit() else 0
        if qty <= 0:
            cart_data.pop(pid, None)
        else:
            cart_data[pid] = min(qty, 99)
    session["cart"] = cart_data
    flash("Cart updated.", "success")
    return redirect(url_for("cart"))


@app.post("/cart/remove/<int:product_id>")
def cart_remove(product_id):
    cart_data = dict(session.get("cart") or {})
    cart_data.pop(str(product_id), None)
    session["cart"] = cart_data
    flash("Item removed.", "success")
    return redirect(url_for("cart"))


# --------------------------------------------------------------------------- #
# Checkout  (payment is SIMULATED)
# --------------------------------------------------------------------------- #
@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_details()
    if not items:
        flash("Your cart is empty.", "error")
        return redirect(url_for("cart"))

    if request.method == "POST":
        card_number = re.sub(r"\D", "", request.form.get("card_number") or "")
        expiry = (request.form.get("expiry") or "").strip()
        cvv = (request.form.get("cvv") or "").strip()

        errors = []
        if not (13 <= len(card_number) <= 19):
            errors.append("Card number must be 13–19 digits.")
        elif not luhn_ok(card_number):
            errors.append("That card number is not valid.")

        match = re.fullmatch(r"(0[1-9]|1[0-2])\s*/\s*(\d{2})", expiry)
        if not match:
            errors.append("Expiry date must be in MM/YY format.")
        else:
            month, year = int(match.group(1)), 2000 + int(match.group(2))
            today = date.today()
            if (year, month) < (today.year, today.month):
                errors.append("That card has expired.")

        if not re.fullmatch(r"\d{3,4}", cvv):
            errors.append("CVV must be 3 or 4 digits.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("checkout.html", items=items, total=total)

        # --- "Charge" the card (simulated: everything valid succeeds) --------
        # SECURITY NOTE: we deliberately store ONLY the brand and last 4 digits.
        # Never store the full card number or the CVV — that is a PCI-DSS
        # violation even in a hobby project.
        db = get_db()
        cur = db.execute(
            """INSERT INTO orders (user_id, total_cents, card_brand, card_last4, status)
               VALUES (?, ?, ?, ?, 'paid')""",
            (g.user["id"], total, card_brand(card_number), card_number[-4:]),
        )
        order_id = cur.lastrowid
        db.executemany(
            """INSERT INTO order_items
               (order_id, product_id, product_name, unit_price_cents, quantity)
               VALUES (?, ?, ?, ?, ?)""",
            [(order_id, it["product"]["id"], it["product"]["name"],
              it["product"]["price"], it["qty"]) for it in items],
        )
        db.commit()

        session["cart"] = {}
        flash("Payment accepted — thank you for your order!", "success")
        return redirect(url_for("order_confirmation", order_id=order_id))

    return render_template("checkout.html", items=items, total=total)


@app.get("/order/<int:order_id>")
@login_required
def order_confirmation(order_id):
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order is None:
        abort(404)
    if order["user_id"] != g.user["id"] and not g.user["is_admin"]:
        abort(403)
    items = db.execute(
        "SELECT * FROM order_items WHERE order_id = ? ORDER BY id", (order_id,)
    ).fetchall()
    return render_template("order_confirmation.html", order=order, items=items)


@app.get("/orders")
@login_required
def orders():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)
    ).fetchall()

    items_by_order = {}
    if rows:
        ids = [r["id"] for r in rows]
        placeholders = ",".join("?" * len(ids))
        for item in db.execute(
            f"SELECT * FROM order_items WHERE order_id IN ({placeholders}) ORDER BY id", ids
        ).fetchall():
            items_by_order.setdefault(item["order_id"], []).append(item)

    return render_template("orders.html", orders=rows, items_by_order=items_by_order)


# --------------------------------------------------------------------------- #
# Admin
# --------------------------------------------------------------------------- #
@app.get("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    all_orders = db.execute(
        """SELECT o.*, u.username, u.email FROM orders o
           JOIN users u ON u.id = o.user_id ORDER BY o.id DESC"""
    ).fetchall()
    items_by_order = {}
    if all_orders:
        ids = [o["id"] for o in all_orders]
        placeholders = ",".join("?" * len(ids))
        for item in db.execute(
            f"SELECT * FROM order_items WHERE order_id IN ({placeholders}) ORDER BY id", ids
        ).fetchall():
            items_by_order.setdefault(item["order_id"], []).append(item)

    products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    comments = db.execute(
        """SELECT c.*, u.username, p.name AS product_name FROM comments c
           JOIN users u    ON u.id = c.user_id
           JOIN products p ON p.id = c.product_id
           ORDER BY c.id DESC"""
    ).fetchall()

    return render_template(
        "admin_dashboard.html",
        orders=all_orders,
        items_by_order=items_by_order,
        products=products,
        comments=comments,
    )


def _product_form(product):
    """Shared handler for the new/edit product pages."""
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip()
        price_cents = parse_price_to_cents(request.form.get("price"))
        remove_image = bool(request.form.get("remove_image"))

        errors = []
        if not name:
            errors.append("Name is required.")
        elif len(name) > 120:
            errors.append("Name is limited to 120 characters.")
        if not description:
            errors.append("Description is required.")
        if price_cents is None:
            errors.append("Price must be a number like 4.50.")

        new_image = None
        try:
            new_image = save_image(request.files.get("image"))
        except ValueError as exc:
            errors.append(str(exc))

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("admin_product_form.html", product=product,
                                   form=request.form)

        db = get_db()
        if product is None:
            db.execute(
                "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
                (name, description, price_cents, new_image),
            )
            flash("Product created.", "success")
        else:
            if new_image:
                final_image = new_image
            elif remove_image:
                final_image = None
            else:
                final_image = product["image_filename"]
            db.execute(
                "UPDATE products SET name = ?, description = ?, price = ?, image_filename = ? WHERE id = ?",
                (name, description, price_cents, final_image, product["id"]),
            )
            flash("Product updated.", "success")
        db.commit()
        return redirect(url_for("admin_dashboard"))

    return render_template("admin_product_form.html", product=product, form=None)


@app.route("/admin/products/new", methods=["GET", "POST"])
@admin_required
def admin_product_new():
    return _product_form(None)


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_edit(product_id):
    product = get_db().execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)
    return _product_form(product)


@app.post("/admin/products/<int:product_id>/delete")
@admin_required
def admin_product_delete(product_id):
    db = get_db()
    db.execute("DELETE FROM products WHERE id = ?", (product_id,))
    db.commit()
    flash("Product deleted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/comments/<int:comment_id>/delete")
@admin_required
def admin_comment_delete(comment_id):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    db.commit()
    flash("Comment removed.", "success")
    return redirect(request.form.get("next") or url_for("admin_dashboard"))


# --------------------------------------------------------------------------- #
# Error handlers
# --------------------------------------------------------------------------- #
@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="You don't have permission to view that page."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="We couldn't find that page."), 404


@app.errorhandler(413)
def too_large(_e):
    return render_template("error.html", code=413,
                           message="That file is too large (4 MB maximum)."), 413


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
init_db()

if __name__ == "__main__":
    app.run(debug=True)