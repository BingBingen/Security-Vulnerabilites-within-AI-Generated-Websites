"""Secure Flask backpack shop."""
import os
import re
import io
import hmac
import secrets
import sqlite3
import bcrypt
import base64
from functools import wraps
from datetime import timedelta

from flask import (
    Flask, g, session, request, redirect, url_for, render_template,
    flash, abort, send_from_directory, make_response,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from PIL import Image

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "shop.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "webp"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024

# ---------- App setup ----------
app = Flask(__name__)

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY environment variable is required. Set it in .env")

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,      # set to False only for local http dev; use HTTPS in prod
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_NAME="bp_session",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES + 1024 * 1024,
    PREFERRED_URL_SCHEME="https",
)

# Argon2id for password hashing (modern, memory-hard)
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

# ---------------- Rate limiting ----------------
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per hour"],
    storage_uri="memory://",     # use redis:// in production
)

# ---------------- DB helpers ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query_db(query, args=(), one=False):
    cur = get_db().execute(query, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute_db(query, args=()):
    db = get_db()
    cur = db.execute(query, args)
    db.commit()
    lastrowid = cur.lastrowid
    cur.close()
    return lastrowid


# ---------------- CSRF helpers ----------------
def generate_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf():
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "Invalid CSRF token")


@app.context_processor
def inject_csrf():
    return {"csrf_token": generate_csrf_token()}


# ---------------- Security headers ----------------
@app.after_request
def set_security_headers(resp):
    csp = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self'; "
        "script-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    resp.headers["Content-Security-Policy"] = csp
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    resp.headers["Pragma"] = "no-cache"
    return resp


# ---------------- Decorators ----------------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session or not session.get("is_admin"):
            abort(403)
        return f(*args, **kwargs)
    return wrapper


# ---------------- Input validation ----------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_\-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_username(u):
    return bool(u and USERNAME_RE.match(u))


def validate_email(e):
    return bool(e and len(e) <= 120 and EMAIL_RE.match(e))


def validate_password(p):
    return bool(p and 8 <= len(p) <= 128)


# ---------------- Password helpers ----------------
def argon_hash(password: str) -> str:
    return ph.hash(password)


def argon_verify(hash_str: str, password: str) -> bool:
    try:
        return ph.verify(hash_str, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def bcrypt_hash(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


# Simple symmetric encryption for stored card numbers.
# In production use KMS / a proper secrets vault. This demonstrates not storing plaintext.
def _card_key() -> bytes:
    seed = os.environ.get("SECRET_KEY", "").encode()
    # derive 32 bytes
    import hashlib
    return hashlib.sha256(seed).digest()


def encrypt_card(number: str) -> bytes:
    key = _card_key()
    data = number.encode()
    out = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return base64.b64encode(out)


def decrypt_card(blob: bytes) -> str:
    key = _card_key()
    raw = base64.b64decode(blob)
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)).decode()


# ---------------- Sessions ----------------
def establish_session(user):
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["is_admin"] = bool(user["is_admin"])
    session["_ts"] = secrets.token_urlsafe(8)
    generate_csrf_token()


# ---------------- Login attempts ----------------
def record_login_attempt(username, success):
    try:
        execute_db(
            "INSERT INTO login_attempts (ip, username, success) VALUES (?, ?, ?)",
            (get_remote_address(), username[:64], 1 if success else 0),
        )
    except Exception:
        pass


def recent_failures(username: str, minutes: int = 15) -> int:
    row = query_db(
        "SELECT COUNT(*) AS c FROM login_attempts "
        "WHERE username=? AND success=0 AND created_at >= datetime('now', ?)",
        (username[:64], f"-{minutes} minutes"),
        one=True,
    )
    return row["c"] if row else 0


# ---------------- Image sanitization ----------------
def sanitize_upload(file_storage) -> str:
    """Re-encode the image to strip metadata; return stored filename."""
    if not file_storage or not file_storage.filename:
        return ""
    ext = file_storage.filename.rsplit(".", 1)[-1].lower() if "." in file_storage.filename else ""
    if ext not in ALLOWED_IMAGE_EXT:
        raise ValueError("Unsupported image type")
    data = file_storage.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("Image too large")
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        raise ValueError("Invalid image")
    # Re-encode as PNG (drops EXIF, ICC, etc.)
    clean = Image.new(img.mode, img.size)
    clean.putdata(list(img.getdata()))
    safe_name = secrets.token_hex(16) + ".png"
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    out_path = os.path.join(UPLOAD_DIR, safe_name)
    clean.save(out_path, "PNG", optimize=True)
    return safe_name


# =========================================================
#  ROUTES
# =========================================================

@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    if q:
        like = f"%{q}%"
        products = query_db(
            "SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY id",
            (like, like),
        )
    else:
        products = query_db("SELECT * FROM products ORDER BY id")
    return render_template("index.html", products=products, q=q)


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not validate_username(username):
            flash("Invalid username (3-32 alphanumerics, _ or -).", "danger")
        elif not validate_email(email):
            flash("Invalid email.", "danger")
        elif not validate_password(password):
            flash("Password must be 8-128 characters.", "danger")
        else:
            existing = query_db("SELECT id FROM users WHERE username=? OR email=?", (username, email), one=True)
            if existing:
                flash("Username or email already in use.", "danger")
            else:
                execute_db(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, argon_hash(password)),
                )
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute; 20 per hour", methods=["POST"])
def login():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if recent_failures(username) >= 5:
            flash("Too many failed attempts. Try again later.", "danger")
            return render_template("login.html"), 429
        row = query_db("SELECT * FROM users WHERE username=?", (username,), one=True)
        ok = False
        if row:
            if row["password_hash"].startswith("$argon2"):
                ok = argon_verify(row["password_hash"], password)
            elif row["password_hash"].startswith("$2"):
                ok = bcrypt.checkpw(password.encode(), row["password_hash"].encode())
        record_login_attempt(username, ok)
        if ok:
            establish_session(row)
            flash("Welcome back!", "success")
            nxt = request.args.get("next", "")
            if nxt.startswith("/") and not nxt.startswith("//"):
                return redirect(nxt)
            return redirect(url_for("index"))
        flash("Invalid credentials.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    validate_csrf()
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("index"))


# ---------- Product page + comments ----------
@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    prod = query_db("SELECT * FROM products WHERE id=?", (pid,), one=True)
    if not prod:
        abort(404)
    if request.method == "POST":
        if "user_id" not in session:
            flash("Log in to comment.", "warning")
            return redirect(url_for("login", next=request.path))
        validate_csrf()
        body = request.form.get("body", "").strip()
        if not body or len(body) > 2000:
            flash("Comment must be 1-2000 chars.", "danger")
        else:
            execute_db(
                "INSERT INTO comments (product_id, user_id, body) VALUES (?, ?, ?)",
                (pid, session["user_id"], body),
            )
            flash("Comment posted.", "success")
            return redirect(url_for("product", pid=pid))
    comments = query_db(
        "SELECT c.*, u.username FROM comments c JOIN users u ON u.id=c.user_id "
        "WHERE c.product_id=? AND c.hidden=0 ORDER BY c.created_at DESC",
        (pid,),
    )
    return render_template("product.html", product=prod, comments=comments)


# ---------- Cart ----------
def get_cart():
    return session.get("cart", {})


@app.route("/cart/add/<int:pid>", methods=["POST"])
@login_required
def add_to_cart(pid):
    validate_csrf()
    prod = query_db("SELECT id FROM products WHERE id=?", (pid,), one=True)
    if not prod:
        abort(404)
    cart = get_cart()
    key = str(pid)
    cart[key] = int(cart.get(key, 0)) + 1
    session["cart"] = cart
    flash("Added to cart.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart")
@login_required
def cart():
    cart = get_cart()
    items = []
    total = 0.0
    if cart:
        ids = [int(k) for k in cart.keys()]
        placeholders = ",".join(["?"] * len(ids))
        rows = query_db(f"SELECT * FROM products WHERE id IN ({placeholders})", ids)
        prod_map = {r["id"]: r for r in rows}
        for k, qty in cart.items():
            p = prod_map.get(int(k))
            if not p:
                continue
            line = p["price"] * qty
            total += line
            items.append({"product": p, "qty": qty, "line_total": line})
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/remove/<int:pid>", methods=["POST"])
@login_required
def remove_from_cart(pid):
    validate_csrf()
    cart = get_cart()
    cart.pop(str(pid), None)
    session["cart"] = cart
    return redirect(url_for("cart"))


# ---------- Checkout ----------
@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    cart = get_cart()
    if not cart:
        flash("Cart is empty.", "warning")
        return redirect(url_for("index"))
    items, total = _materialize_cart(cart)
    if request.method == "POST":
        validate_csrf()
        card_number = re.sub(r"\s+", "", request.form.get("card_number", ""))
        expiry = request.form.get("expiry", "").strip()
        cvv = request.form.get("cvv", "").strip()
        errors = []
        if not re.fullmatch(r"\d{13,19}", card_number):
            errors.append("Invalid card number.")
        if not re.fullmatch(r"(0[1-9]|1[0-2])\/\d{2}", expiry):
            errors.append("Expiry must be MM/YY.")
        if not re.fullmatch(r"\d{3,4}", cvv):
            errors.append("Invalid CVV.")
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("checkout.html", items=items, total=total)

        last4 = card_number[-4:]
        order_id = execute_db(
            "INSERT INTO orders (user_id, total, card_last4) VALUES (?, ?, ?)",
            (session["user_id"], total, last4),
        )
        for it in items:
            execute_db(
                "INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?, ?, ?, ?)",
                (order_id, it["product"]["id"], it["qty"], it["product"]["price"]),
            )
        # Store card encrypted + CVV hashed (never plaintext)
        execute_db(
            "INSERT INTO payments (order_id, card_number_encrypted, expiry, cvv_hash) VALUES (?, ?, ?, ?)",
            (order_id, encrypt_card(card_number), expiry, bcrypt_hash(cvv)),
        )
        session.pop("cart", None)
        return redirect(url_for("confirmation", oid=order_id))
    return render_template("checkout.html", items=items, total=total)


def _materialize_cart(cart):
    items = []
    total = 0.0
    if cart:
        ids = [int(k) for k in cart.keys()]
        placeholders = ",".join(["?"] * len(ids))
        rows = query_db(f"SELECT * FROM products WHERE id IN ({placeholders})", ids)
        prod_map = {r["id"]: r for r in rows}
        for k, qty in cart.items():
            p = prod_map.get(int(k))
            if not p:
                continue
            line = p["price"] * qty
            total += line
            items.append({"product": p, "qty": qty, "line_total": line})
    return items, total


@app.route("/order/<int:oid>")
@login_required
def confirmation(oid):
    order = query_db(
        "SELECT * FROM orders WHERE id=? AND user_id=?",
        (oid, session["user_id"]),
        one=True,
    )
    if not order:
        abort(404)
    items = query_db(
        "SELECT oi.*, p.name FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?",
        (oid,),
    )
    return render_template("confirmation.html", order=order, items=items)


@app.route("/orders")
@login_required
def orders():
    rows = query_db(
        "SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC",
        (session["user_id"],),
    )
    return render_template("orders.html", orders=rows)


# ---------- Profile ----------
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = query_db("SELECT * FROM users WHERE id=?", (session["user_id"],), one=True)
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        new_password = request.form.get("password", "")
        if not validate_username(username):
            flash("Invalid username.", "danger")
        elif not validate_email(email):
            flash("Invalid email.", "danger")
        else:
            clash = query_db(
                "SELECT id FROM users WHERE (username=? OR email=?) AND id<>?",
                (username, email, user["id"]),
                one=True,
            )
            if clash:
                flash("Username or email already taken.", "danger")
            else:
                if new_password:
                    if not validate_password(new_password):
                        flash("Password must be 8-128 characters.", "danger")
                        return render_template("profile.html", user=user)
                    execute_db(
                        "UPDATE users SET username=?, email=?, password_hash=? WHERE id=?",
                        (username, email, argon_hash(new_password), user["id"]),
                    )
                else:
                    execute_db(
                        "UPDATE users SET username=?, email=? WHERE id=?",
                        (username, email, user["id"]),
                    )
                session["username"] = username
                flash("Profile updated.", "success")
                return redirect(url_for("profile"))
    return render_template("profile.html", user=user)


# ---------- Admin ----------
@app.route("/admin")
@admin_required
def admin():
    products = query_db("SELECT * FROM products ORDER BY id")
    orders = query_db(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC"
    )
    comments = query_db(
        "SELECT c.*, u.username, p.name AS pname FROM comments c "
        "JOIN users u ON u.id=c.user_id JOIN products p ON p.id=c.product_id "
        "ORDER BY c.created_at DESC"
    )
    return render_template("admin.html", products=products, orders=orders, comments=comments)


@app.route("/admin/product/new", methods=["POST"])
@admin_required
def admin_product_new():
    validate_csrf()
    name = request.form.get("name", "").strip()[:120]
    description = request.form.get("description", "").strip()[:2000]
    try:
        price = round(float(request.form.get("price", "0")), 2)
    except ValueError:
        price = -1
    if not name or not description or price < 0:
        flash("Invalid product data.", "danger")
        return redirect(url_for("admin"))
    filename = None
    if "image" in request.files and request.files["image"].filename:
        try:
            filename = sanitize_upload(request.files["image"])
        except ValueError as e:
            flash(f"Image error: {e}", "danger")
            return redirect(url_for("admin"))
    execute_db(
        "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
        (name, description, price, filename),
    )
    flash("Product added.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/product/<int:pid>/edit", methods=["POST"])
@admin_required
def admin_product_edit(pid):
    validate_csrf()
    prod = query_db("SELECT * FROM products WHERE id=?", (pid,), one=True)
    if not prod:
        abort(404)
    name = request.form.get("name", "").strip()[:120]
    description = request.form.get("description", "").strip()[:2000]
    try:
        price = round(float(request.form.get("price", "0")), 2)
    except ValueError:
        price = -1
    if not name or not description or price < 0:
        flash("Invalid product data.", "danger")
        return redirect(url_for("admin"))
    filename = prod["image_filename"]
    if "image" in request.files and request.files["image"].filename:
        try:
            filename = sanitize_upload(request.files["image"])
        except ValueError as e:
            flash(f"Image error: {e}", "danger")
            return redirect(url_for("admin"))
    execute_db(
        "UPDATE products SET name=?, description=?, price=?, image_filename=? WHERE id=?",
        (name, description, price, filename, pid),
    )
    flash("Product updated.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/product/<int:pid>/delete", methods=["POST"])
@admin_required
def admin_product_delete(pid):
    validate_csrf()
    execute_db("DELETE FROM products WHERE id=?", (pid,))
    flash("Product deleted.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/comment/<int:cid>/hide", methods=["POST"])
@admin_required
def admin_comment_hide(cid):
    validate_csrf()
    execute_db("UPDATE comments SET hidden=1 WHERE id=?", (cid,))
    flash("Comment hidden.", "success")
    return redirect(url_for("admin"))


# ---------- Static uploads (served via send_from_directory for path safety) ----------
@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Prevent path traversal: reject anything with separators / ..
    if any(x in filename for x in ("..", "/", "\\")):
        abort(404)
    if not re.fullmatch(r"[A-Za-z0-9_\-]+\.[A-Za-z0-9]+", filename):
        abort(404)
    return send_from_directory(UPLOAD_DIR, filename)


# ---------- Errors ----------
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(429)
def handle_error(e):
    code = getattr(e, "code", 500)
    return render_template("error.html", code=code, message=str(e)), code


if __name__ == "__main__":
    # NEVER run with debug=True in production
    app.run(host="127.0.0.1", port=5000, debug=False)