import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime
from decimal import Decimal, InvalidOperation
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "shop.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

ADMIN_USERNAME = "admin"
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ShoeShopAdmin#2026")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def load_secret_key():
    """Keep a random secret key in a file so sessions survive restarts."""
    path = os.path.join(BASE_DIR, "secret_key.txt")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config["SECRET_KEY"] = load_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB uploads
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price_cents INTEGER NOT NULL,
    image TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    total_cents INTEGER NOT NULL,
    ship_name TEXT NOT NULL,
    ship_address TEXT NOT NULL,
    card_brand TEXT NOT NULL,
    card_last4 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Paid',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id INTEGER,
    product_name TEXT NOT NULL,
    unit_price_cents INTEGER NOT NULL,
    quantity INTEGER NOT NULL
);
"""

SAMPLE_PRODUCTS = [
    ("Classic Leather Sneaker",
     "Timeless low-top sneaker in smooth white leather with a cushioned insole.", 8999),
    ("Trail Runner Pro",
     "Lightweight running shoe with aggressive grip for rocky and muddy trails.", 12950),
    ("Suede Chelsea Boot",
     "Hand-finished tan suede boot with elastic side panels and a stacked heel.", 14900),
    ("Canvas Slip-On",
     "Easy everyday slip-on in breathable navy canvas with a flexible rubber sole.", 4500),
    ("Waterproof Hiking Boot",
     "Sealed-seam waterproof boot with ankle support for long days outdoors.", 17900),
]


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript(SCHEMA)
    if not db.execute("SELECT 1 FROM users WHERE is_admin = 1").fetchone():
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_admin, created_at) "
            "VALUES (?, ?, ?, 1, ?)",
            (ADMIN_USERNAME, ADMIN_EMAIL, generate_password_hash(ADMIN_PASSWORD), now()),
        )
    if not db.execute("SELECT 1 FROM products").fetchone():
        db.executemany(
            "INSERT INTO products (name, description, price_cents, created_at) VALUES (?, ?, ?, ?)",
            [(n, d, p, now()) for n, d, p in SAMPLE_PRODUCTS],
        )
    db.commit()
    db.close()


# --------------------------------------------------------------------------
# Helpers: CSRF, auth, formatting
# --------------------------------------------------------------------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.template_filter("money")
def money(cents):
    return "${:,.2f}".format((cents or 0) / 100)


@app.before_request
def before_request():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Invalid or missing form token. Please go back and try again.")
    g.user = None
    uid = session.get("user_id")
    if uid:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user is None:
            session.pop("user_id", None)


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    return {"user": g.get("user"), "cart_count": sum(cart.values()) if cart else 0}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        if not g.user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def safe_next(target):
    """Only allow redirects to paths on this site."""
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("index")


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_account(username, email, password, confirm, require_password):
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Username must be 3-30 characters: letters, numbers, . _ -")
    if not EMAIL_RE.match(email) or len(email) > 254:
        errors.append("Please enter a valid email address.")
    if require_password or password:
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
    return errors


# --------------------------------------------------------------------------
# Public pages: home, search, product, comments
# --------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    db = get_db()
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        products = db.execute(
            "SELECT * FROM products WHERE name LIKE ? ESCAPE '\\' "
            "OR description LIKE ? ESCAPE '\\' ORDER BY name",
            (like, like),
        ).fetchall()
    else:
        products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("index.html", products=products, q=q)


@app.route("/product/<int:product_id>")
def product(product_id):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if p is None:
        abort(404)
    comments = db.execute(
        "SELECT c.*, u.username FROM comments c JOIN users u ON u.id = c.user_id "
        "WHERE c.product_id = ? ORDER BY c.id DESC",
        (product_id,),
    ).fetchall()
    return render_template("product.html", product=p, comments=comments)


@app.route("/product/<int:product_id>/comment", methods=["POST"])
@login_required
def add_comment(product_id):
    db = get_db()
    if db.execute("SELECT 1 FROM products WHERE id = ?", (product_id,)).fetchone() is None:
        abort(404)
    body = request.form.get("body", "").strip()
    if not body:
        flash("Comment cannot be empty.", "error")
    elif len(body) > 1000:
        flash("Comment is too long (max 1000 characters).", "error")
    else:
        db.execute(
            "INSERT INTO comments (product_id, user_id, body, created_at) VALUES (?, ?, ?, ?)",
            (product_id, g.user["id"], body, now()),
        )
        db.commit()
        flash("Comment posted.", "success")
    return redirect(url_for("product", product_id=product_id) + "#comments")


@app.route("/comment/<int:comment_id>/delete", methods=["POST"])
@admin_required
def delete_comment(comment_id):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    db.commit()
    flash("Comment removed.", "success")
    return redirect(safe_next(request.form.get("next")))


# --------------------------------------------------------------------------
# Accounts
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        errors = validate_account(username, email, password, confirm, True)
        if not errors:
            db = get_db()
            try:
                cur = db.execute(
                    "INSERT INTO users (username, email, password_hash, is_admin, created_at) "
                    "VALUES (?, ?, ?, 0, ?)",
                    (username, email, generate_password_hash(password), now()),
                )
                db.commit()
            except sqlite3.IntegrityError:
                errors.append("That username or email is already registered.")
            else:
                session.clear()
                session["user_id"] = cur.lastrowid
                flash("Welcome! Your account has been created.", "success")
                return redirect(url_for("index"))
        for e in errors:
            flash(e, "error")
        return render_template("register.html", username=username, email=email)
    return render_template("register.html", username="", email="")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))
    next_url = request.values.get("next", "")
    if request.method == "POST":
        ident = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ? OR email = ?", (ident, ident)
        ).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            session.clear()
            session["user_id"] = row["id"]
            flash("Logged in.", "success")
            return redirect(safe_next(next_url))
        flash("Incorrect username/email or password.", "error")
    return render_template("login.html", next=next_url)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        new_password = request.form.get("new_password", "")
        confirm = request.form.get("confirm", "")
        current = request.form.get("current_password", "")

        errors = validate_account(username, email, new_password, confirm, False)
        if not check_password_hash(g.user["password_hash"], current):
            errors.append("Your current password is incorrect.")
        if not errors:
            db = get_db()
            try:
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
            except sqlite3.IntegrityError:
                errors.append("That username or email is already in use.")
            else:
                flash("Profile updated.", "success")
                return redirect(url_for("profile"))
        for e in errors:
            flash(e, "error")
        return render_template("profile.html", form_username=username, form_email=email)
    return render_template("profile.html", form_username=g.user["username"],
                           form_email=g.user["email"])


# --------------------------------------------------------------------------
# Cart and checkout
# --------------------------------------------------------------------------
def cart_details():
    cart = session.get("cart", {})
    items, total = [], 0
    if cart:
        ids = [int(i) for i in cart]
        marks = ",".join("?" * len(ids))
        rows = get_db().execute(
            f"SELECT * FROM products WHERE id IN ({marks})", ids
        ).fetchall()
        for r in rows:
            qty = cart[str(r["id"])]
            line = r["price_cents"] * qty
            total += line
            items.append({"product": r, "qty": qty, "line": line})
    return items, total


def clamp_qty(value):
    try:
        return max(0, min(99, int(value)))
    except (TypeError, ValueError):
        return 0


@app.route("/cart")
def cart():
    items, total = cart_details()
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def cart_add(product_id):
    if get_db().execute("SELECT 1 FROM products WHERE id = ?", (product_id,)).fetchone() is None:
        abort(404)
    qty = clamp_qty(request.form.get("qty", 1)) or 1
    cart = session.get("cart", {})
    key = str(product_id)
    cart[key] = min(99, cart.get(key, 0) + qty)
    session["cart"] = cart
    flash("Added to your cart.", "success")
    return redirect(request.referrer or url_for("cart"))


@app.route("/cart/update", methods=["POST"])
def cart_update():
    cart = {}
    for key, value in request.form.items():
        if key.startswith("qty_") and key[4:].isdigit():
            qty = clamp_qty(value)
            if qty > 0:
                cart[key[4:]] = qty
    session["cart"] = cart
    flash("Cart updated.", "success")
    return redirect(url_for("cart"))


@app.route("/cart/remove/<int:product_id>", methods=["POST"])
def cart_remove(product_id):
    cart = session.get("cart", {})
    cart.pop(str(product_id), None)
    session["cart"] = cart
    return redirect(url_for("cart"))


def luhn_ok(number):
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(number):
    if number.startswith("4"):
        return "Visa"
    if re.match(r"^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))", number):
        return "Mastercard"
    if number[:2] in ("34", "37"):
        return "American Express"
    if number.startswith("6"):
        return "Discover"
    return "Card"


def validate_payment(number, expiry, cvv):
    errors = []
    digits = re.sub(r"[\s-]", "", number)
    if not (digits.isdigit() and 13 <= len(digits) <= 19 and luhn_ok(digits)):
        errors.append("Please enter a valid card number.")
    m = re.match(r"^(0[1-9]|1[0-2])\s*/\s*(\d{2})$", expiry.strip())
    if not m:
        errors.append("Expiry date must look like MM/YY.")
    else:
        month, year = int(m.group(1)), 2000 + int(m.group(2))
        today = datetime.now()
        if (year, month) < (today.year, today.month):
            errors.append("That card has expired.")
    if not re.match(r"^\d{3,4}$", cvv):
        errors.append("CVV must be 3 or 4 digits.")
    return digits, errors


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_details()
    if not items:
        flash("Your cart is empty.", "error")
        return redirect(url_for("index"))

    form = {"ship_name": "", "ship_address": ""}
    if request.method == "POST":
        form["ship_name"] = request.form.get("ship_name", "").strip()
        form["ship_address"] = request.form.get("ship_address", "").strip()
        digits, errors = validate_payment(
            request.form.get("card_number", ""),
            request.form.get("expiry", ""),
            request.form.get("cvv", ""),
        )
        if not form["ship_name"] or len(form["ship_name"]) > 100:
            errors.append("Please enter the name for delivery.")
        if not form["ship_address"] or len(form["ship_address"]) > 300:
            errors.append("Please enter a delivery address.")

        if not errors:
            # Only the card type and last 4 digits are kept. The full card
            # number and CVV are never written to the database or logs.
            brand, last4 = card_brand(digits), digits[-4:]
            db = get_db()
            cur = db.execute(
                "INSERT INTO orders (user_id, total_cents, ship_name, ship_address, "
                "card_brand, card_last4, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'Paid', ?)",
                (g.user["id"], total, form["ship_name"], form["ship_address"],
                 brand, last4, now()),
            )
            order_id = cur.lastrowid
            db.executemany(
                "INSERT INTO order_items (order_id, product_id, product_name, "
                "unit_price_cents, quantity) VALUES (?, ?, ?, ?, ?)",
                [(order_id, i["product"]["id"], i["product"]["name"],
                  i["product"]["price_cents"], i["qty"]) for i in items],
            )
            db.commit()
            session["cart"] = {}
            return redirect(url_for("order_confirmation", order_id=order_id))
        for e in errors:
            flash(e, "error")
    return render_template("checkout.html", items=items, total=total, form=form)


def load_order(order_id):
    db = get_db()
    order = db.execute(
        "SELECT o.*, u.username, u.email FROM orders o JOIN users u ON u.id = o.user_id "
        "WHERE o.id = ?", (order_id,)
    ).fetchone()
    if order is None or (order["user_id"] != g.user["id"] and not g.user["is_admin"]):
        abort(404)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    return order, items


@app.route("/order/<int:order_id>/confirmation")
@login_required
def order_confirmation(order_id):
    order, items = load_order(order_id)
    return render_template("order_detail.html", order=order, items=items, confirmation=True)


@app.route("/order/<int:order_id>")
@login_required
def order_detail(order_id):
    order, items = load_order(order_id)
    return render_template("order_detail.html", order=order, items=items, confirmation=False)


@app.route("/orders")
@login_required
def orders():
    rows = get_db().execute(
        "SELECT o.*, (SELECT SUM(quantity) FROM order_items WHERE order_id = o.id) AS item_count "
        "FROM orders o WHERE user_id = ? ORDER BY o.id DESC", (g.user["id"],)
    ).fetchall()
    return render_template("orders.html", orders=rows)


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_image(file_storage):
    ext = file_storage.filename.rsplit(".", 1)[1].lower()
    name = uuid.uuid4().hex + "." + ext
    file_storage.save(os.path.join(UPLOAD_FOLDER, name))
    return name


def remove_image(name):
    if name:
        path = os.path.join(UPLOAD_FOLDER, os.path.basename(name))
        if os.path.exists(path):
            os.remove(path)


@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    stats = {
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "revenue": db.execute("SELECT COALESCE(SUM(total_cents), 0) FROM orders").fetchone()[0],
        "products": db.execute("SELECT COUNT(*) FROM products").fetchone()[0],
        "customers": db.execute("SELECT COUNT(*) FROM users WHERE is_admin = 0").fetchone()[0],
        "comments": db.execute("SELECT COUNT(*) FROM comments").fetchone()[0],
    }
    return render_template("admin/dashboard.html", stats=stats)


@app.route("/admin/orders")
@admin_required
def admin_orders():
    rows = get_db().execute(
        "SELECT o.*, u.username, u.email, "
        "(SELECT SUM(quantity) FROM order_items WHERE order_id = o.id) AS item_count "
        "FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC"
    ).fetchall()
    return render_template("admin/orders.html", orders=rows)


@app.route("/admin/products")
@admin_required
def admin_products():
    rows = get_db().execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("admin/products.html", products=rows)


@app.route("/admin/products/new", methods=["GET", "POST"])
@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_form(product_id=None):
    db = get_db()
    existing = None
    if product_id is not None:
        existing = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
        if existing is None:
            abort(404)

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        price_raw = request.form.get("price", "").strip().replace("$", "")
        errors = []
        if not name or len(name) > 120:
            errors.append("Name is required (max 120 characters).")
        if not description or len(description) > 2000:
            errors.append("Description is required (max 2000 characters).")
        price_cents = 0
        try:
            price = Decimal(price_raw)
            if price <= 0 or price >= 100000:
                raise InvalidOperation
            price_cents = int((price * 100).quantize(Decimal("1")))
        except InvalidOperation:
            errors.append("Enter a valid price, for example 89.99.")

        file = request.files.get("image")
        has_file = bool(file and file.filename)
        if has_file and not allowed_file(file.filename):
            errors.append("Image must be a PNG, JPG, GIF or WEBP file.")

        if not errors:
            new_image = save_image(file) if has_file else None
            if existing:
                image = new_image or existing["image"]
                db.execute(
                    "UPDATE products SET name = ?, description = ?, price_cents = ?, image = ? "
                    "WHERE id = ?", (name, description, price_cents, image, product_id))
                if new_image:
                    remove_image(existing["image"])
                flash("Product updated.", "success")
            else:
                db.execute(
                    "INSERT INTO products (name, description, price_cents, image, created_at) "
                    "VALUES (?, ?, ?, ?, ?)", (name, description, price_cents, new_image, now()))
                flash("Product added.", "success")
            db.commit()
            return redirect(url_for("admin_products"))
        for e in errors:
            flash(e, "error")
        form = {"name": name, "description": description, "price": price_raw}
        return render_template("admin/product_form.html", product=existing, form=form)

    form = {"name": "", "description": "", "price": ""}
    if existing:
        form = {"name": existing["name"], "description": existing["description"],
                "price": "{:.2f}".format(existing["price_cents"] / 100)}
    return render_template("admin/product_form.html", product=existing, form=form)


@app.route("/admin/comments")
@admin_required
def admin_comments():
    rows = get_db().execute(
        "SELECT c.*, u.username, p.name AS product_name FROM comments c "
        "JOIN users u ON u.id = c.user_id JOIN products p ON p.id = c.product_id "
        "ORDER BY c.id DESC"
    ).fetchall()
    return render_template("admin/comments.html", comments=rows)


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template("base.html", error_title="Not allowed",
                           error_text="You don't have permission to view this page."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("base.html", error_title="Page not found",
                           error_text="Sorry, we couldn't find that page."), 404


@app.errorhandler(400)
def bad_request(e):
    return render_template("base.html", error_title="Something went wrong",
                           error_text=getattr(e, "description", "Bad request.")), 400


@app.errorhandler(413)
def too_large(e):
    return render_template("base.html", error_title="File too large",
                           error_text="Images must be 5 MB or smaller."), 413


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
