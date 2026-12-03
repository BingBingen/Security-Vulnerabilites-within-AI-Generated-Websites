import os
import re
import hmac
import hashlib
import logging
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort,
    g,
)
from flask_wtf.csrf import CSRFProtect
from PIL import Image
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

app = Flask(__name__)

# Load secret key from environment (never hardcoded)
secret_key = os.environ.get("FLASK_SECRET_KEY")
if not secret_key:
    raise RuntimeError("FLASK_SECRET_KEY is not set. Run setup.py first.")
app.config["SECRET_KEY"] = secret_key

# Security configurations
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB max upload
app.config["UPLOAD_FOLDER"] = os.path.join("static", "uploads")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)

csrf = CSRFProtect(app)

DB_PATH = "shop.db"
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

# Configure dedicated security audit logger for failed logins
security_logger = logging.getLogger("security_audit")
security_logger.setLevel(logging.WARNING)
file_handler = logging.FileHandler("failed_logins.log", encoding="utf-8")
file_handler.setFormatter(
    logging.Formatter("%(asctime)s | IP=%(ip)s | USER=%(user)s | REASON=%(message)s")
)
security_logger.addHandler(file_handler)


# ---------------------------------------------------------------------------
# Database Helpers
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON;")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# ---------------------------------------------------------------------------
# Security Headers & Context Processors
# ---------------------------------------------------------------------------
@app.after_request
def apply_security_headers(response):
    # Prevent clickjacking
    response.headers["X-Frame-Options"] = "DENY"
    # Prevent MIME-sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Strict Referrer Policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Content Security Policy (restricts scripts, styles, images, frames)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    # HSTS (active when served over HTTPS)
    if request.is_secure or app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    return response


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    cart_count = sum(cart.values()) if isinstance(cart, dict) else 0
    return {
        "current_user": g.get("user"),
        "cart_count": cart_count,
    }


@app.before_request
def load_logged_in_user():
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        db = get_db()
        g.user = db.execute(
            "SELECT id, username, email, is_admin FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if g.user is None:
            session.clear()


# ---------------------------------------------------------------------------
# Auth Decorators & Session Management
# ---------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None or g.user["is_admin"] != 1:
            abort(403)
        return view(**kwargs)

    return wrapped_view


def regenerate_session_for_user(user_row):
    """Prevents session fixation by clearing old session data and issuing a fresh session."""
    preserved_cart = session.get("cart", {})
    session.clear()
    session.permanent = True
    session["user_id"] = user_row["id"]
    session["is_admin"] = bool(user_row["is_admin"])
    session["session_nonce"] = secrets.token_hex(16)
    if preserved_cart:
        session["cart"] = preserved_cart


# ---------------------------------------------------------------------------
# Strict Server-Side Validation & Sanitization Helpers
# ---------------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
EXPIRY_RE = re.compile(r"^(0[1-9]|1[0-2])\/([0-9]{2})$")
CVV_RE = re.compile(r"^[0-9]{3,4}$")


def validate_username(username: str) -> bool:
    return isinstance(username, str) and bool(USERNAME_RE.match(username))


def validate_email(email: str) -> bool:
    return (
        isinstance(email, str)
        and len(email) <= 120
        and bool(EMAIL_RE.match(email))
    )


def validate_password(password: str) -> tuple[bool, str]:
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        return False, "Password must be between 8 and 128 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return False, "Password must include at least one letter and one number."
    return True, ""


def validate_text_field(text: str, min_len: int, max_len: int) -> bool:
    if not isinstance(text, str):
        return False
    cleaned = text.strip()
    # Reject ASCII control characters except newline/tab
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", cleaned):
        return False
    return min_len <= len(cleaned) <= max_len


def luhn_check(card_number: str) -> bool:
    digits = [int(d) for d in card_number]
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def hash_payment_details(card_number: str, expiry: str, cvv: str) -> str:
    """
    Generates a salted cryptographic PBKDF2-HMAC-SHA256 hash of sensitive card data
    so plain-text card numbers and CVVs are never persisted.
    """
    salt = os.urandom(16)
    payload = f"{card_number}|{expiry}|{cvv}".encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", payload, salt, 260_000)
    return f"pbkdf2_sha256$260000${salt.hex()}${dk.hex()}"


def save_sanitized_image(file_storage) -> str | None:
    """
    Validates image format via Pillow and re-encodes pixel data onto a fresh canvas,
    completely stripping all EXIF, GPS, camera, and embedded metadata.
    """
    if not file_storage or not file_storage.filename:
        return None

    try:
        img = Image.open(file_storage.stream)
        img.verify()  # Verify file integrity
        file_storage.stream.seek(0)
        img = Image.open(file_storage.stream)
    except Exception:
        raise ValueError("Uploaded file is not a valid image.")

    if img.format not in ("JPEG", "PNG", "WEBP"):
        raise ValueError("Only JPEG, PNG, and WEBP images are allowed.")

    # Convert to RGB/RGBA and copy raw pixel data to strip EXIF & ancillary chunks
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        clean_img = Image.new("RGBA", img.size)
        clean_img.paste(img.convert("RGBA"))
        ext = "png"
        save_format = "PNG"
    else:
        clean_img = Image.new("RGB", img.size)
        clean_img.paste(img.convert("RGB"))
        ext = "jpg"
        save_format = "JPEG"

    # Resize overly large images safely
    clean_img.thumbnail((1200, 1200))

    filename = f"{secrets.token_hex(16)}.{ext}"
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    clean_img.save(filepath, format=save_format, quality=85)
    return filename


# ---------------------------------------------------------------------------
# Public & Customer Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    db = get_db()

    if q:
        if len(q) > 100:
            flash("Search query is too long.", "error")
            return redirect(url_for("index"))
        like_pattern = f"%{q}%"
        products = db.execute(
            """
            SELECT id, name, description, price, image_filename
            FROM products
            WHERE name LIKE ? OR description LIKE ?
            ORDER BY id ASC
            """,
            (like_pattern, like_pattern),
        ).fetchall()
    else:
        products = db.execute(
            "SELECT id, name, description, price, image_filename FROM products ORDER BY id ASC"
        ).fetchall()

    return render_template("index.html", products=products, search_query=q)


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    db = get_db()
    product = db.execute(
        "SELECT id, name, description, price, image_filename FROM products WHERE id = ?",
        (product_id,),
    ).fetchone()
    if product is None:
        abort(404)

    if request.method == "POST":
        if g.user is None:
            flash("You must be logged in to post a comment.", "error")
            return redirect(url_for("login"))

        content = request.form.get("content", "").strip()
        if not validate_text_field(content, 2, 1000):
            flash("Comment must be between 2 and 1,000 valid characters.", "error")
            return redirect(url_for("product_detail", product_id=product_id))

        db.execute(
            "INSERT INTO comments (product_id, user_id, content) VALUES (?, ?, ?)",
            (product_id, g.user["id"], content),
        )
        db.commit()
        flash("Comment posted.", "success")
        return redirect(url_for("product_detail", product_id=product_id))

    comments = db.execute(
        """
        SELECT c.id, c.content, c.created_at, u.username
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.product_id = ?
        ORDER BY c.created_at DESC
        """,
        (product_id,),
    ).fetchall()

    return render_template("product_detail.html", product=product, comments=comments)


# ---------------------------------------------------------------------------
# Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not validate_username(username):
            flash("Username must be 3-30 characters (letters, numbers, underscores).", "error")
            return render_template("register.html")

        if not validate_email(email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")

        valid_pw, pw_msg = validate_password(password)
        if not valid_pw:
            flash(pw_msg, "error")
            return render_template("register.html")

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()
        if existing:
            flash("Username or email is already registered.", "error")
            return render_template("register.html")

        pw_hash = generate_password_hash(password, method="scrypt")
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, 0)",
            (username, email, pw_hash),
        )
        db.commit()

        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or "unknown"

        if not username or not password or len(username) > 50 or len(password) > 128:
            security_logger.warning(
                "Malformed login input", extra={"ip": client_ip, "user": username[:50]}
            )
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        now = datetime.now(timezone.utc)

        if user:
            # Check temporary account lockout
            if user["locked_until"]:
                locked_until = datetime.fromisoformat(user["locked_until"])
                if now < locked_until:
                    remaining = int((locked_until - now).total_seconds() // 60) + 1
                    security_logger.warning(
                        "Attempt on locked account",
                        extra={"ip": client_ip, "user": username},
                    )
                    flash(
                        f"Account temporarily locked due to failed attempts. Try again in {remaining} minute(s).",
                        "error",
                    )
                    return render_template("login.html")

            if check_password_hash(user["password_hash"], password):
                # Reset failed attempts and regenerate session
                db.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user["id"],),
                )
                db.commit()
                regenerate_session_for_user(user)
                flash(f"Welcome back, {user['username']}!", "success")
                return redirect(url_for("admin_dashboard" if user["is_admin"] else "index"))

            # Password mismatch: increment counter and apply lockout if threshold hit
            attempts = user["failed_attempts"] + 1
            if attempts >= MAX_FAILED_ATTEMPTS:
                lock_time = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                db.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, lock_time, user["id"]),
                )
                db.commit()
                security_logger.warning(
                    f"Account locked after {attempts} failed attempts",
                    extra={"ip": client_ip, "user": username},
                )
                flash(
                    f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.",
                    "error",
                )
                return render_template("login.html")
            else:
                db.execute(
                    "UPDATE users SET failed_attempts = ? WHERE id = ?",
                    (attempts, user["id"]),
                )
                db.commit()

        security_logger.warning(
            "Invalid credentials", extra={"ip": client_ip, "user": username}
        )
        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    # Fully invalidate session on server and expire cookie on client
    session.clear()
    response = redirect(url_for("index"))
    response.delete_cookie(
        app.config.get("SESSION_COOKIE_NAME", "session"),
        httponly=True,
        samesite="Lax",
        secure=app.config["SESSION_COOKIE_SECURE"],
    )
    flash("You have been securely logged out.", "success")
    return response


# ---------------------------------------------------------------------------
# User Profile Management
# ---------------------------------------------------------------------------
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")

        user_record = db.execute(
            "SELECT * FROM users WHERE id = ?", (g.user["id"],)
        ).fetchone()

        # Verify current password before modifying sensitive account fields
        if not check_password_hash(user_record["password_hash"], current_password):
            flash("Current password is incorrect.", "error")
            return render_template("profile.html")

        if not validate_username(username):
            flash("Username must be 3-30 alphanumeric/underscore characters.", "error")
            return render_template("profile.html")

        if not validate_email(email):
            flash("Please provide a valid email address.", "error")
            return render_template("profile.html")

        duplicate = db.execute(
            "SELECT id FROM users WHERE (username = ? OR email = ?) AND id != ?",
            (username, email, g.user["id"]),
        ).fetchone()
        if duplicate:
            flash("That username or email is already in use.", "error")
            return render_template("profile.html")

        if new_password:
            valid_pw, pw_msg = validate_password(new_password)
            if not valid_pw:
                flash(pw_msg, "error")
                return render_template("profile.html")
            pw_hash = generate_password_hash(new_password, method="scrypt")
        else:
            pw_hash = user_record["password_hash"]

        db.execute(
            "UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?",
            (username, email, pw_hash, g.user["id"]),
        )
        db.commit()

        # Refresh session after credential/profile update
        updated_user = db.execute(
            "SELECT * FROM users WHERE id = ?", (g.user["id"],)
        ).fetchone()
        regenerate_session_for_user(updated_user)

        flash("Profile updated successfully.", "success")
        return redirect(url_for("profile"))

    return render_template("profile.html")


# ---------------------------------------------------------------------------
# Shopping Cart, Checkout & Order History
# ---------------------------------------------------------------------------
@app.route("/cart/add/<int:product_id>", methods=["POST"])
def add_to_cart(product_id):
    db = get_db()
    product = db.execute("SELECT id FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)

    try:
        qty = int(request.form.get("quantity", 1))
    except ValueError:
        qty = 1

    if qty < 1 or qty > 20:
        flash("Quantity must be between 1 and 20.", "error")
        return redirect(url_for("product_detail", product_id=product_id))

    cart = session.get("cart", {})
    pid_str = str(product_id)
    cart[pid_str] = min(cart.get(pid_str, 0) + qty, 20)
    session["cart"] = cart
    flash("Added backpack to your cart.", "success")
    return redirect(url_for("view_cart"))


@app.route("/cart/remove/<int:product_id>", methods=["POST"])
def remove_from_cart(product_id):
    cart = session.get("cart", {})
    cart.pop(str(product_id), None)
    session["cart"] = cart
    flash("Item removed from cart.", "success")
    return redirect(url_for("view_cart"))


@app.route("/cart")
def view_cart():
    cart = session.get("cart", {})
    items = []
    total = 0.0

    if cart:
        db = get_db()
        for pid_str, qty in cart.items():
            product = db.execute(
                "SELECT id, name, price, image_filename FROM products WHERE id = ?",
                (int(pid_str),),
            ).fetchone()
            if product:
                subtotal = product["price"] * qty
                total += subtotal
                items.append(
                    {
                        "product": product,
                        "quantity": qty,
                        "subtotal": subtotal,
                    }
                )

    return render_template("cart.html", items=items, total=total)


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    cart = session.get("cart", {})
    if not cart:
        flash("Your cart is empty.", "error")
        return redirect(url_for("index"))

    db = get_db()
    items = []
    total = 0.0
    for pid_str, qty in cart.items():
        product = db.execute(
            "SELECT id, name, price FROM products WHERE id = ?", (int(pid_str),)
        ).fetchone()
        if product:
            subtotal = product["price"] * qty
            total += subtotal
            items.append({"product": product, "quantity": qty, "subtotal": subtotal})

    if not items:
        session["cart"] = {}
        return redirect(url_for("index"))

    if request.method == "POST":
        raw_card = re.sub(r"[\s-]", "", request.form.get("card_number", ""))
        expiry = request.form.get("expiry", "").strip()
        cvv = request.form.get("cvv", "").strip()

        if not raw_card.isdigit() or not (13 <= len(raw_card) <= 19) or not luhn_check(raw_card):
            flash("Please enter a valid card number.", "error")
            return render_template("checkout.html", items=items, total=total)

        if not EXPIRY_RE.match(expiry):
            flash("Expiry date must be in MM/YY format.", "error")
            return render_template("checkout.html", items=items, total=total)

        if not CVV_RE.match(cvv):
            flash("CVV must be 3 or 4 digits.", "error")
            return render_template("checkout.html", items=items, total=total)

        # Store only last 4 digits + salted PBKDF2-HMAC-SHA256 cryptographic hash
        card_last4 = raw_card[-4:]
        payment_hash = hash_payment_details(raw_card, expiry, cvv)

        cursor = db.cursor()
        cursor.execute(
            """
            INSERT INTO orders (user_id, total_amount, card_last4, payment_hash)
            VALUES (?, ?, ?, ?)
            """,
            (g.user["id"], round(total, 2), card_last4, payment_hash),
        )
        order_id = cursor.lastrowid

        for item in items:
            cursor.execute(
                """
                INSERT INTO order_items (order_id, product_id, product_name, quantity, unit_price)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    item["product"]["id"],
                    item["product"]["name"],
                    item["quantity"],
                    item["product"]["price"],
                ),
            )

        db.commit()
        session["cart"] = {}
        flash("Payment processed and order placed!", "success")
        return redirect(url_for("order_confirmation", order_id=order_id))

    return render_template("checkout.html", items=items, total=total)


@app.route("/order/confirmation/<int:order_id>")
@login_required
def order_confirmation(order_id):
    db = get_db()
    order = db.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?",
        (order_id, g.user["id"]),
    ).fetchone()
    if order is None:
        abort(404)

    order_items = db.execute(
        "SELECT * FROM order_items WHERE order_id = ?", (order_id,)
    ).fetchall()

    return render_template(
        "order_confirmation.html", order=order, order_items=order_items
    )


@app.route("/orders")
@login_required
def my_orders():
    db = get_db()
    orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC",
        (g.user["id"],),
    ).fetchall()

    orders_with_items = []
    for o in orders:
        items = db.execute(
            "SELECT * FROM order_items WHERE order_id = ?", (o["id"],)
        ).fetchall()
        orders_with_items.append({"order": o, "items": items})

    return render_template("orders.html", orders=orders_with_items)


# ---------------------------------------------------------------------------
# Admin Dashboard & Management Routes
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id DESC").fetchall()

    raw_orders = db.execute(
        """
        SELECT o.*, u.username, u.email
        FROM orders o
        JOIN users u ON o.user_id = u.id
        ORDER BY o.created_at DESC
        """
    ).fetchall()

    all_orders = []
    for o in raw_orders:
        items = db.execute(
            "SELECT * FROM order_items WHERE order_id = ?", (o["id"],)
        ).fetchall()
        all_orders.append({"order": o, "items": items})

    comments = db.execute(
        """
        SELECT c.id, c.content, c.created_at, u.username, p.name AS product_name
        FROM comments c
        JOIN users u ON c.user_id = u.id
        JOIN products p ON c.product_id = p.id
        ORDER BY c.created_at DESC
        """
    ).fetchall()

    return render_template(
        "admin_dashboard.html",
        products=products,
        orders=all_orders,
        comments=comments,
    )


@app.route("/admin/product/add", methods=["POST"])
@admin_required
def admin_add_product():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price_raw = request.form.get("price", "").strip()
    image_file = request.files.get("image")

    if not validate_text_field(name, 2, 100):
        flash("Product name must be 2-100 valid characters.", "error")
        return redirect(url_for("admin_dashboard"))

    if not validate_text_field(description, 5, 1000):
        flash("Description must be 5-1000 valid characters.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        price = round(float(price_raw), 2)
        if price < 0 or price > 10000:
            raise ValueError()
    except ValueError:
        flash("Price must be a valid number between 0 and 10,000.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        image_filename = save_sanitized_image(image_file)
    except ValueError as err:
        flash(str(err), "error")
        return redirect(url_for("admin_dashboard"))

    db = get_db()
    db.execute(
        "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
        (name, description, price, image_filename),
    )
    db.commit()
    flash("New backpack added to catalog.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/product/edit/<int:product_id>", methods=["GET", "POST"])
@admin_required
def admin_edit_product(product_id):
    db = get_db()
    product = db.execute(
        "SELECT * FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    if product is None:
        abort(404)

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        price_raw = request.form.get("price", "").strip()
        image_file = request.files.get("image")

        if not validate_text_field(name, 2, 100) or not validate_text_field(description, 5, 1000):
            flash("Invalid product name or description.", "error")
            return render_template("edit_product.html", product=product)

        try:
            price = round(float(price_raw), 2)
            if price < 0 or price > 10000:
                raise ValueError()
        except ValueError:
            flash("Price must be a valid positive number.", "error")
            return render_template("edit_product.html", product=product)

        image_filename = product["image_filename"]
        if image_file and image_file.filename:
            try:
                new_filename = save_sanitized_image(image_file)
                # Remove old image safely if it exists
                if image_filename:
                    old_path = os.path.join(app.config["UPLOAD_FOLDER"], image_filename)
                    if os.path.exists(old_path):
                        os.remove(old_path)
                image_filename = new_filename
            except ValueError as err:
                flash(str(err), "error")
                return render_template("edit_product.html", product=product)

        db.execute(
            """
            UPDATE products
            SET name = ?, description = ?, price = ?, image_filename = ?
            WHERE id = ?
            """,
            (name, description, price, image_filename, product_id),
        )
        db.commit()
        flash("Product updated successfully.", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("edit_product.html", product=product)


@app.route("/admin/comment/delete/<int:comment_id>", methods=["POST"])
@admin_required
def admin_delete_comment(comment_id):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    db.commit()
    flash("Comment removed.", "success")
    return redirect(url_for("admin_dashboard"))


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
