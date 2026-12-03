"""Boba shop web application (Flask + SQLite)."""
import logging
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------
# Paths & configuration
# --------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
DATABASE = INSTANCE_DIR / "boba.db"
INSTANCE_DIR.mkdir(exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("boba")


def load_secret_key():
    """SECRET_KEY from the environment, else a random key persisted on disk."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_file = INSTANCE_DIR / "secret_key"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key)
    return key


COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SHOP_NAME=os.environ.get("SHOP_NAME", "My Boba Shop"),
    MAX_CONTENT_LENGTH=3 * 1024 * 1024,          # 3 MB upload cap
    SESSION_COOKIE_NAME="boba_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,          # set COOKIE_SECURE=1 behind HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    WTF_CSRF_TIME_LIMIT=7200,
)

csrf = CSRFProtect(app)
limiter = Limiter(key_func=get_remote_address, app=app,
                  default_limits=["600 per hour"], storage_uri="memory://")

ORDER_STATUSES = ("pending", "preparing", "ready", "completed", "cancelled")
MAX_QTY = 20
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
PRICE_RE = re.compile(r"^\d{1,4}(\.\d{1,2})?$")
IMAGE_NAME_RE = re.compile(r"^[0-9a-f]{32}\.(png|jpg|gif|webp)$")
# Used so that login takes the same time whether or not the account exists.
DUMMY_HASH = generate_password_hash("not-a-real-password")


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
    session_token TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
    image TEXT,
    active INTEGER NOT NULL DEFAULT 1,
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
    status TEXT NOT NULL DEFAULT 'pending',
    card_brand TEXT NOT NULL,
    card_last4 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id INTEGER REFERENCES products(id),
    product_name TEXT NOT NULL,
    unit_price_cents INTEGER NOT NULL,
    quantity INTEGER NOT NULL
);
"""

SAMPLE_PRODUCTS = [
    ("Classic Milk Tea", "Fragrant black tea with creamy milk and chewy tapioca pearls.", 550),
    ("Taro Milk Tea", "Smooth, nutty taro blended with milk tea and topped with boba.", 600),
    ("Brown Sugar Boba Latte", "Fresh milk over warm brown-sugar syrup pearls with tiger stripes.", 650),
    ("Mango Passionfruit Green Tea", "Bright jasmine green tea with mango, passionfruit and popping boba.", 575),
    ("Matcha Oat Milk Latte", "Ceremonial-grade matcha whisked with oat milk and honey boba.", 625),
]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables, the admin account and the sample products (first run only)."""
    db = get_db()
    db.executescript(SCHEMA)
    if db.execute("SELECT 1 FROM users WHERE is_admin = 1").fetchone() is None:
        password = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        generated = "ADMIN_PASSWORD" not in os.environ or not os.environ["ADMIN_PASSWORD"]
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_admin, session_token, created_at) "
            "VALUES (?, ?, ?, 1, ?, ?)",
            ("admin", "admin@example.com", generate_password_hash(password),
             secrets.token_hex(16), now_iso()))
        if generated:
            print("=" * 60)
            print("ADMIN ACCOUNT CREATED")
            print("  username: admin")
            print(f"  password: {password}")
            print("Save this now - it is shown only once. Change it from")
            print("the Profile page after logging in.")
            print("=" * 60)
    if db.execute("SELECT 1 FROM products LIMIT 1").fetchone() is None:
        db.executemany(
            "INSERT INTO products (name, description, price_cents, created_at) VALUES (?, ?, ?, ?)",
            [(n, d, p, now_iso()) for n, d, p in SAMPLE_PRODUCTS])
    db.commit()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
@app.template_filter("money")
def money(cents):
    return f"${int(cents) // 100:,}.{int(cents) % 100:02d}"


@app.context_processor
def inject_globals():
    cart = session.get("cart")
    count = sum(cart.values()) if isinstance(cart, dict) else 0
    return {"shop_name": app.config["SHOP_NAME"], "cart_count": count,
            "order_statuses": ORDER_STATUSES}


def safe_next(target):
    """Only allow same-site relative redirects (prevents open redirects)."""
    if (target and target.startswith("/") and not target.startswith("//")
            and "\\" not in target and "\n" not in target and "\r" not in target):
        return target
    return None


@app.before_request
def load_user():
    g.user = None
    if request.endpoint == "static":
        return
    uid = session.get("user_id")
    if uid is None:
        return
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    token = str(session.get("token", ""))
    if user is None or not secrets.compare_digest(user["session_token"], token):
        session.clear()
        return
    g.user = user


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    if COOKIE_SECURE:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.endpoint != "static" and (g.get("user") or request.path in ("/login", "/register")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "error")
            nxt = request.full_path.rstrip("?") if request.method == "GET" else None
            return redirect(url_for("login", next=nxt) if nxt else url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not g.user["is_admin"]:
            log.warning("Forbidden admin access by user_id=%s path=%s", g.user["id"], request.path)
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def start_session(user, keep_cart=None):
    session.clear()                      # prevents session fixation
    session["user_id"] = user["id"]
    session["token"] = user["session_token"]
    session.permanent = True
    if keep_cart:
        session["cart"] = keep_cart


def validate_new_password(pw, confirm):
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if len(pw) > 128:
        return "Password must be at most 128 characters."
    if pw != confirm:
        return "Passwords do not match."
    return None


def validate_account_fields(username, email):
    if not USERNAME_RE.match(username):
        return "Username must be 3-30 characters: letters, numbers, dot, dash or underscore."
    if len(email) > 254 or not EMAIL_RE.match(email):
        return "Please enter a valid email address."
    return None


# --------------------------------------------------------------------------
# Image upload helpers
# --------------------------------------------------------------------------
def detect_image_type(head):
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    return None


def save_image(file_storage):
    """Verify real image content by magic bytes; store under a random name."""
    head = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    ext = detect_image_type(head)
    if ext is None:
        raise ValueError("Image must be a PNG, JPEG, GIF or WebP file.")
    name = f"{secrets.token_hex(16)}.{ext}"
    file_storage.save(UPLOAD_DIR / name)
    return name


def remove_image(name):
    if name and IMAGE_NAME_RE.match(name):
        try:
            (UPLOAD_DIR / name).unlink()
        except FileNotFoundError:
            pass


# --------------------------------------------------------------------------
# Public pages: home, search, product, comments
# --------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()[:100]
    db = get_db()
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        products = db.execute(
            "SELECT * FROM products WHERE active = 1 AND "
            "(name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\') ORDER BY name",
            (like, like)).fetchall()
    else:
        products = db.execute("SELECT * FROM products WHERE active = 1 ORDER BY id").fetchall()
    return render_template("index.html", products=products, q=q)


@app.route("/product/<int:pid>")
def product(pid):
    db = get_db()
    item = db.execute("SELECT * FROM products WHERE id = ? AND active = 1", (pid,)).fetchone()
    if item is None:
        abort(404)
    comments = db.execute(
        "SELECT c.id, c.body, c.created_at, u.username FROM comments c "
        "JOIN users u ON u.id = c.user_id WHERE c.product_id = ? ORDER BY c.id DESC",
        (pid,)).fetchall()
    return render_template("product.html", product=item, comments=comments)


@app.post("/product/<int:pid>/comment")
@limiter.limit("10 per minute")
@login_required
def add_comment(pid):
    db = get_db()
    if db.execute("SELECT 1 FROM products WHERE id = ? AND active = 1", (pid,)).fetchone() is None:
        abort(404)
    body = request.form.get("body", "").strip()
    if not body or len(body) > 1000:
        flash("Comments must be between 1 and 1000 characters.", "error")
    else:
        db.execute("INSERT INTO comments (product_id, user_id, body, created_at) VALUES (?, ?, ?, ?)",
                   (pid, g.user["id"], body, now_iso()))
        db.commit()
        flash("Comment posted.", "success")
    return redirect(url_for("product", pid=pid))


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        error = validate_account_fields(username, email) or validate_new_password(password, confirm)
        if error:
            flash(error, "error")
        else:
            db = get_db()
            try:
                cur = db.execute(
                    "INSERT INTO users (username, email, password_hash, is_admin, session_token, created_at) "
                    "VALUES (?, ?, ?, 0, ?, ?)",
                    (username, email, generate_password_hash(password),
                     secrets.token_hex(16), now_iso()))
                db.commit()
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")
            else:
                user = db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
                start_session(user)
                log.info("New user registered id=%s", user["id"])
                flash("Welcome! Your account has been created.", "success")
                return redirect(url_for("index"))
        return render_template("register.html", username=username, email=email)
    return render_template("register.html", username="", email="")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        ident = request.form.get("username", "").strip()[:254]
        password = request.form.get("password", "")[:128]
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ? OR email = ?", (ident, ident)).fetchone()
        ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
        if user and ok:
            start_session(user)
            log.info("Login success user_id=%s ip=%s", user["id"], get_remote_address())
            flash("Logged in.", "success")
            return redirect(safe_next(request.args.get("next")) or url_for("index"))
        log.warning("Login failure for %r ip=%s", ident, get_remote_address())
        flash("Invalid username/email or password.", "error")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------
# Profile
# --------------------------------------------------------------------------
@app.route("/profile", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        current = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm = request.form.get("confirm", "")
        error = validate_account_fields(username, email)
        if not error and not check_password_hash(g.user["password_hash"], current):
            error = "Your current password is incorrect."
        if not error and new_pw:
            error = validate_new_password(new_pw, confirm)
        if error:
            flash(error, "error")
            return render_template("profile.html", username=username, email=email)
        db = get_db()
        try:
            if new_pw:
                # Rotating the token signs out every other session of this user.
                db.execute("UPDATE users SET username=?, email=?, password_hash=?, session_token=? WHERE id=?",
                           (username, email, generate_password_hash(new_pw),
                            secrets.token_hex(16), g.user["id"]))
            else:
                db.execute("UPDATE users SET username=?, email=? WHERE id=?",
                           (username, email, g.user["id"]))
            db.commit()
        except sqlite3.IntegrityError:
            flash("That username or email is already in use.", "error")
            return render_template("profile.html", username=username, email=email)
        user = db.execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        cart = session.get("cart")
        start_session(user, keep_cart=cart if isinstance(cart, dict) else None)
        log.info("Profile updated user_id=%s password_changed=%s", user["id"], bool(new_pw))
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html", username=g.user["username"], email=g.user["email"])


# --------------------------------------------------------------------------
# Cart & checkout
# --------------------------------------------------------------------------
def get_cart():
    cart = session.get("cart")
    return dict(cart) if isinstance(cart, dict) else {}


def parse_qty(raw, default=1):
    try:
        qty = int(raw)
    except (TypeError, ValueError):
        return default
    return max(0, min(MAX_QTY, qty))


def cart_lines():
    """Prices always come from the database, never from the client."""
    cart = get_cart()
    ids = [int(k) for k in cart if k.isdigit()]
    if not ids:
        return [], 0
    marks = ",".join("?" for _ in ids)
    rows = get_db().execute(
        f"SELECT id, name, price_cents, image FROM products WHERE active = 1 AND id IN ({marks})",
        ids).fetchall()
    lines, total = [], 0
    for r in rows:
        qty = max(1, min(MAX_QTY, int(cart.get(str(r["id"]), 1))))
        line_total = qty * r["price_cents"]
        total += line_total
        lines.append({"id": r["id"], "name": r["name"], "price_cents": r["price_cents"],
                      "image": r["image"], "qty": qty, "line_total": line_total})
    return lines, total


@app.route("/cart")
@login_required
def cart_view():
    lines, total = cart_lines()
    return render_template("cart.html", lines=lines, total=total, max_qty=MAX_QTY)


@app.post("/cart/add/<int:pid>")
@login_required
def cart_add(pid):
    if get_db().execute("SELECT 1 FROM products WHERE id = ? AND active = 1", (pid,)).fetchone() is None:
        abort(404)
    qty = max(1, parse_qty(request.form.get("quantity"), 1))
    cart = get_cart()
    cart[str(pid)] = min(MAX_QTY, cart.get(str(pid), 0) + qty)
    session["cart"] = cart
    flash("Added to your cart.", "success")
    return redirect(url_for("cart_view"))


@app.post("/cart/update/<int:pid>")
@login_required
def cart_update(pid):
    cart = get_cart()
    if str(pid) in cart:
        qty = parse_qty(request.form.get("quantity"), cart[str(pid)])
        if qty == 0:
            cart.pop(str(pid))
        else:
            cart[str(pid)] = qty
        session["cart"] = cart
    return redirect(url_for("cart_view"))


@app.post("/cart/remove/<int:pid>")
@login_required
def cart_remove(pid):
    cart = get_cart()
    cart.pop(str(pid), None)
    session["cart"] = cart
    return redirect(url_for("cart_view"))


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
    if re.match(r"^(5[1-5]|2(2[2-9][1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720))", number):
        return "Mastercard"
    if number[:2] in ("34", "37"):
        return "Amex"
    if number.startswith("6"):
        return "Discover"
    return "Card"


def validate_payment(form):
    number = re.sub(r"[ -]", "", form.get("card_number", ""))
    if not number.isdigit() or not 13 <= len(number) <= 19 or not luhn_ok(number):
        return None, "Please enter a valid card number."
    m = re.match(r"^(0[1-9]|1[0-2])\s*/\s*(\d{2})$", form.get("expiry", "").strip())
    if not m:
        return None, "Expiry date must look like MM/YY."
    today = datetime.now(timezone.utc)
    if (2000 + int(m.group(2)), int(m.group(1))) < (today.year, today.month):
        return None, "That card has expired."
    cvv = form.get("cvv", "").strip()
    if not re.match(r"^\d{3,4}$", cvv):
        return None, "CVV must be 3 or 4 digits."
    # Only the brand and last 4 digits are kept. The full number and the CVV
    # are validated here and then discarded - they are never stored or logged.
    return {"brand": card_brand(number), "last4": number[-4:]}, None


@app.route("/checkout", methods=["GET", "POST"])
@limiter.limit("20 per hour", methods=["POST"])
@login_required
def checkout():
    lines, total = cart_lines()
    if not lines:
        flash("Your cart is empty.", "error")
        return redirect(url_for("cart_view"))
    if request.method == "POST":
        card, error = validate_payment(request.form)
        if error:
            flash(error, "error")
            return render_template("checkout.html", lines=lines, total=total)
        db = get_db()
        try:
            cur = db.execute(
                "INSERT INTO orders (user_id, total_cents, status, card_brand, card_last4, created_at) "
                "VALUES (?, ?, 'pending', ?, ?, ?)",
                (g.user["id"], total, card["brand"], card["last4"], now_iso()))
            order_id = cur.lastrowid
            db.executemany(
                "INSERT INTO order_items (order_id, product_id, product_name, unit_price_cents, quantity) "
                "VALUES (?, ?, ?, ?, ?)",
                [(order_id, l["id"], l["name"], l["price_cents"], l["qty"]) for l in lines])
            db.commit()
        except sqlite3.Error:
            db.rollback()
            log.exception("Order creation failed")
            flash("Sorry, we couldn't place your order. Please try again.", "error")
            return render_template("checkout.html", lines=lines, total=total)
        session.pop("cart", None)
        log.info("Order placed id=%s user_id=%s total=%s", order_id, g.user["id"], total)
        return redirect(url_for("order_confirmation", oid=order_id))
    return render_template("checkout.html", lines=lines, total=total)


# --------------------------------------------------------------------------
# Orders (customer)
# --------------------------------------------------------------------------
def load_order(oid, allow_admin=False):
    """Fetch an order only if it belongs to the current user (prevents IDOR)."""
    db = get_db()
    order = db.execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?",
        (oid,)).fetchone()
    if order is None or (order["user_id"] != g.user["id"] and not (allow_admin and g.user["is_admin"])):
        abort(404)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (oid,)).fetchall()
    return order, items


@app.route("/orders")
@login_required
def orders():
    rows = get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return render_template("orders.html", orders=rows)


@app.route("/orders/<int:oid>")
@login_required
def order_detail(oid):
    order, items = load_order(oid)
    return render_template("order_detail.html", order=order, items=items)


@app.route("/orders/<int:oid>/confirmation")
@login_required
def order_confirmation(oid):
    order, items = load_order(oid)
    return render_template("confirmation.html", order=order, items=items)


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    stats = {
        "orders": db.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        "revenue": db.execute("SELECT COALESCE(SUM(total_cents), 0) FROM orders WHERE status != 'cancelled'").fetchone()[0],
        "products": db.execute("SELECT COUNT(*) FROM products").fetchone()[0],
        "comments": db.execute("SELECT COUNT(*) FROM comments").fetchone()[0],
        "customers": db.execute("SELECT COUNT(*) FROM users WHERE is_admin = 0").fetchone()[0],
    }
    return render_template("admin/dashboard.html", stats=stats)


@app.route("/admin/orders")
@admin_required
def admin_orders():
    rows = get_db().execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC").fetchall()
    return render_template("admin/orders.html", orders=rows)


@app.route("/admin/orders/<int:oid>")
@admin_required
def admin_order_detail(oid):
    order, items = load_order(oid, allow_admin=True)
    return render_template("admin/order_detail.html", order=order, items=items)


@app.post("/admin/orders/<int:oid>/status")
@admin_required
def admin_order_status(oid):
    status = request.form.get("status", "")
    if status not in ORDER_STATUSES:
        abort(400)
    db = get_db()
    db.execute("UPDATE orders SET status = ? WHERE id = ?", (status, oid))
    db.commit()
    flash("Order status updated.", "success")
    return redirect(url_for("admin_order_detail", oid=oid))


@app.route("/admin/products")
@admin_required
def admin_products():
    rows = get_db().execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("admin/products.html", products=rows)


@app.route("/admin/products/new", methods=["GET", "POST"])
@app.route("/admin/products/<int:pid>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_form(pid=None):
    db = get_db()
    existing = None
    if pid is not None:
        existing = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if existing is None:
            abort(404)
    form = {"name": existing["name"] if existing else "",
            "description": existing["description"] if existing else "",
            "price": f"{existing['price_cents'] / 100:.2f}" if existing else "",
            "active": bool(existing["active"]) if existing else True}
    if request.method == "POST":
        form = {"name": request.form.get("name", "").strip(),
                "description": request.form.get("description", "").strip(),
                "price": request.form.get("price", "").strip(),
                "active": request.form.get("active") == "on"}
        error = None
        if not 1 <= len(form["name"]) <= 80:
            error = "Name must be 1-80 characters."
        elif not 1 <= len(form["description"]) <= 500:
            error = "Description must be 1-500 characters."
        elif not PRICE_RE.match(form["price"]):
            error = "Price must be a number like 5.50."
        if not error:
            price_cents = int((Decimal(form["price"]) * 100).to_integral_value())
        upload = request.files.get("image")
        new_image = None
        if not error and upload and upload.filename:
            try:
                new_image = save_image(upload)
            except ValueError as exc:
                error = str(exc)
        if error:
            flash(error, "error")
        else:
            if existing:
                image = new_image or existing["image"]
                db.execute("UPDATE products SET name=?, description=?, price_cents=?, image=?, active=? WHERE id=?",
                           (form["name"], form["description"], price_cents, image, int(form["active"]), pid))
                if new_image:
                    remove_image(existing["image"])
            else:
                db.execute("INSERT INTO products (name, description, price_cents, image, active, created_at) "
                           "VALUES (?, ?, ?, ?, ?, ?)",
                           (form["name"], form["description"], price_cents, new_image,
                            int(form["active"]), now_iso()))
            db.commit()
            log.info("Product saved by admin user_id=%s", g.user["id"])
            flash("Product saved.", "success")
            return redirect(url_for("admin_products"))
    return render_template("admin/product_form.html", form=form, product=existing)


@app.route("/admin/comments")
@admin_required
def admin_comments():
    rows = get_db().execute(
        "SELECT c.id, c.body, c.created_at, u.username, p.name AS product_name, p.id AS product_id "
        "FROM comments c JOIN users u ON u.id = c.user_id JOIN products p ON p.id = c.product_id "
        "ORDER BY c.id DESC").fetchall()
    return render_template("admin/comments.html", comments=rows)


@app.post("/admin/comments/<int:cid>/delete")
@admin_required
def admin_comment_delete(cid):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (cid,))
    db.commit()
    log.info("Comment %s removed by admin user_id=%s", cid, g.user["id"])
    flash("Comment removed.", "success")
    return redirect(safe_next(request.form.get("next")) or url_for("admin_comments"))


# --------------------------------------------------------------------------
# Error handlers (no stack traces or internals leak to users)
# --------------------------------------------------------------------------
def error_page(code, message):
    return render_template("error.html", code=code, message=message), code


@app.errorhandler(CSRFError)
def handle_csrf(_e):
    return error_page(400, "Your form expired or was invalid. Please go back, refresh and try again.")


@app.errorhandler(400)
def handle_400(_e):
    return error_page(400, "That request couldn't be processed.")


@app.errorhandler(403)
def handle_403(_e):
    return error_page(403, "You don't have permission to view this page.")


@app.errorhandler(404)
def handle_404(_e):
    return error_page(404, "We couldn't find that page.")


@app.errorhandler(413)
def handle_413(_e):
    return error_page(413, "That file is too large (3 MB maximum).")


@app.errorhandler(429)
def handle_429(_e):
    return error_page(429, "Too many requests. Please wait a moment and try again.")


@app.errorhandler(500)
def handle_500(_e):
    return error_page(500, "Something went wrong on our side.")


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
