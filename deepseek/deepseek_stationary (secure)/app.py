"""Paper & Ink — a small stationery shop (Flask + SQLite)."""
import os
import re
import secrets
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from functools import wraps

from dotenv import load_dotenv
from flask import (Flask, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

import db as database
import security as sec
from config import Config
from db import get_db, q, x

# --------------------------------------------------------------------------
# Validation patterns
# --------------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$")
MIN_PASSWORD_LEN = 12

SEED_PRODUCTS = [
    ("A5 Hardback Notebook", "Lay-flat dotted notebook, 160 pages, 120 gsm paper.", 1499),
    ("Fountain Pen — Matte Black", "Fine nib, converter included, smooth ink flow.", 2450),
    ("Gel Pens (Pack of 6)", "0.5 mm quick-dry black gel ink. Great for notes.", 899),
    ("Washi Tape Set", "Twelve decorative rolls, 15 mm wide, easy to tear.", 1125),
    ("Desk Organiser Caddy", "Bamboo caddy with three compartments for pens and clips.", 3200),
]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def parse_price(raw):
    """'12.99' -> 1299 cents, or None if invalid."""
    value = sec.clean_text(raw, 20).replace("$", "").replace(",", "")
    try:
        amount = Decimal(value)
    except (InvalidOperation, ValueError):
        return None
    if amount < 0 or amount > Decimal("100000"):
        return None
    return int((amount * 100).quantize(Decimal("1")))


def rate_limited(bucket: str, limit: int, window_minutes: int) -> bool:
    """Sliding-window limiter. Records the event unless already over the limit."""
    since = sec.iso(sec.utcnow() - timedelta(minutes=window_minutes))
    row = q("SELECT COUNT(*) AS c FROM rate_events WHERE bucket = ? AND created_at >= ?",
            (bucket, since), one=True)
    if (row["c"] if row else 0) >= limit:
        return True
    x("INSERT INTO rate_events (bucket, created_at) VALUES (?, ?)", (bucket, sec.now_iso()))
    return False


def log_attempt(identifier: str, ip: str, success: bool, reason: str) -> None:
    """Audit auth events. Never receives or stores a password."""
    x("""INSERT INTO login_attempts (identifier, ip, success, reason, created_at)
         VALUES (?, ?, ?, ?, ?)""",
      (identifier[:254], ip[:64], 1 if success else 0, reason[:32], sec.now_iso()))


def start_session(user_id: int, ip: str) -> None:
    """Regenerate the session (fixation defence) and register it server-side."""
    session.clear()
    sid = secrets.token_urlsafe(32)
    now = sec.utcnow()
    expires = now + current_app.permanent_session_lifetime
    x("""INSERT INTO user_sessions (user_id, token_hash, ip, user_agent,
                                    created_at, expires_at, revoked)
         VALUES (?, ?, ?, ?, ?, ?, 0)""",
      (user_id, sec.sha256_hex(sid), ip,
       sec.clean_text(request.user_agent.string, 255),
       sec.iso(now), sec.iso(expires)))
    session.permanent = True
    session["uid"] = user_id
    session["sid"] = sid
    sec.rotate_csrf_token()
    # Keep at most 5 live sessions per user; older ones are revoked.
    x("""UPDATE user_sessions SET revoked = 1
         WHERE user_id = ? AND revoked = 0 AND id NOT IN
               (SELECT id FROM user_sessions WHERE user_id = ? ORDER BY id DESC LIMIT 5)""",
      (user_id, user_id))


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def card_brand(pan: str) -> str:
    if pan.startswith("4"):
        return "Visa"
    if pan[:2] in {"51", "52", "53", "54", "55"} or 2221 <= int(pan[:4] or 0) <= 2720:
        return "Mastercard"
    if pan[:2] in {"34", "37"}:
        return "American Express"
    if pan.startswith("6"):
        return "Discover"
    return "Card"


def validate_card_form(form):
    """Return (errors, card_dict). CVV is validated but never stored."""
    errors = []
    holder = sec.clean_text(form.get("cardholder", ""), 80)
    pan = re.sub(r"[\s-]", "", form.get("card_number", "") or "")
    expiry = sec.clean_text(form.get("expiry", ""), 7)
    cvv = (form.get("cvv", "") or "").strip()

    if not holder:
        errors.append("Cardholder name is required.")
    if not re.fullmatch(r"\d{12,19}", pan):
        errors.append("Card number must be 12–19 digits.")
    elif not luhn_ok(pan):
        errors.append("That card number is not valid.")

    month = year = None
    match = re.fullmatch(r"(0[1-9]|1[0-2])\s*/\s*(\d{2}|\d{4})", expiry)
    if not match:
        errors.append("Expiry date must be in MM/YY format.")
    else:
        month, year = int(match.group(1)), int(match.group(2))
        if year < 100:
            year += 2000
        now = sec.utcnow()
        if (year, month) < (now.year, now.month):
            errors.append("That card has expired.")

    if not re.fullmatch(r"\d{3,4}", cvv):
        errors.append("CVV must be 3 or 4 digits.")

    if errors:
        return errors, None

    return [], {
        "holder": holder,
        "pan": pan,
        "last4": pan[-4:],
        "brand": card_brand(pan),
        "exp": f"{month:02d}/{year}",
    }


def read_product_form(form):
    """Validate name/description/price. Returns (data, errors)."""
    errors = []
    name = sec.clean_text(form.get("name", ""), 120)
    description = sec.clean_text(form.get("description", ""), 2000)
    price_cents = parse_price(form.get("price", ""))
    if len(name) < 2:
        errors.append("Product name must be at least 2 characters.")
    if price_cents is None:
        errors.append("Price must be a number between 0 and 100000.")
    return {"name": name, "description": description, "price_cents": price_cents}, errors


# --------------------------------------------------------------------------
# Access-control decorators
# --------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.get("user"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.get("user"):
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        if not g.user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# --------------------------------------------------------------------------
# App factory
# --------------------------------------------------------------------------
def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    if not app.config["SECRET_KEY"] or len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError(
            "SECRET_KEY is missing or too short. Set it in .env "
            '(python -c "import secrets; print(secrets.token_urlsafe(64))").'
        )

    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    if app.config.get("TRUST_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0)

    app.teardown_appcontext(database.close_db)
    app.logger.setLevel("INFO")

    register_hooks(app)
    register_filters(app)
    register_error_handlers(app)
    register_routes(app)
    return app


# --------------------------------------------------------------------------
# Request hooks
# --------------------------------------------------------------------------
def register_hooks(app):
    @app.before_request
    def load_logged_in_user():
        g.user = None
        uid, sid = session.get("uid"), session.get("sid")
        if not uid or not sid:
            return
        row = q("""SELECT s.expires_at, s.revoked,
                          u.id, u.username, u.email, u.is_admin
                   FROM user_sessions s
                   JOIN users u ON u.id = s.user_id
                   WHERE s.user_id = ? AND s.token_hash = ?""",
                (uid, sec.sha256_hex(sid)), one=True)
        if (not row or row["revoked"]
                or sec.parse_iso(row["expires_at"]) <= sec.utcnow()):
            session.clear()
            return
        g.user = {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "is_admin": bool(row["is_admin"]),
        }

    @app.before_request
    def csrf_protect():
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            sec.validate_csrf()

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; object-src 'none'; "
            "frame-ancestors 'none'; form-action 'self'; "
            "img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "font-src 'self'; connect-src 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, max-age=0, must-revalidate"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    @app.context_processor
    def inject_globals():
        count = 0
        if g.get("user"):
            row = q("SELECT COALESCE(SUM(quantity), 0) AS c FROM cart_items WHERE user_id = ?",
                    (g.user["id"],), one=True)
            count = row["c"] if row else 0
        return {"csrf_token": sec.get_csrf_token, "cart_count": count}


def register_filters(app):
    @app.template_filter("money")
    def money(cents):
        try:
            return f"${int(cents) / 100:,.2f}"
        except (TypeError, ValueError):
            return "$0.00"

    @app.template_filter("shortdt")
    def shortdt(value):
        try:
            return sec.parse_iso(value).strftime("%d %b %Y, %H:%M UTC")
        except Exception:
            return value or ""


def register_error_handlers(app):
    def render_error(code, title, message):
        return render_template(f"errors/{code}.html", title=title, message=message), code

    @app.errorhandler(400)
    def bad_request(e):
        return render_error(400, "Bad request",
                            getattr(e, "description", "The request could not be processed."))

    @app.errorhandler(403)
    def forbidden(e):
        return render_error(403, "Forbidden", "You do not have permission to view this page.")

    @app.errorhandler(404)
    def not_found(e):
        return render_error(404, "Not found", "We could not find that page.")

    @app.errorhandler(413)
    def too_large(e):
        return render_error(413, "File too large", "Your upload exceeded the size limit.")

    @app.errorhandler(429)
    def too_many(e):
        return render_error(429, "Slow down", "Too many requests. Please try again later.")

    @app.errorhandler(500)
    def server_error(e):
        current_app.logger.exception("Unhandled server error")
        return render_error(500, "Something went wrong",
                            "An unexpected error occurred. Please try again.")


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
def register_routes(app):

    # ---------- Public shop -------------------------------------------------
    @app.route("/")
    def index():
        products = q("""SELECT id, name, description, price_cents, image_filename
                        FROM products ORDER BY id""")
        return render_template("index.html", products=products, q="")

    @app.route("/search")
    def search():
        term = sec.clean_text(request.args.get("q", ""), 100)
        if not term:
            return redirect(url_for("index"))
        escaped = (term.replace("\\", "\\\\")
                       .replace("%", "\\%")
                       .replace("_", "\\_"))
        like = f"%{escaped}%"
        products = q("""SELECT id, name, description, price_cents, image_filename
                        FROM products
                        WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\'
                        ORDER BY name""", (like, like))
        return render_template("index.html", products=products, q=term)

    @app.route("/product/<int:product_id>")
    def product_detail(product_id):
        product = q("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
        if not product:
            abort(404)
        comments = q("""SELECT c.id, c.body, c.created_at, u.username
                        FROM comments c JOIN users u ON u.id = c.user_id
                        WHERE c.product_id = ? AND c.is_hidden = 0
                        ORDER BY c.created_at DESC""", (product_id,))
        return render_template("product.html", product=product, comments=comments)

    @app.route("/product/<int:product_id>/comment", methods=["POST"])
    @login_required
    def add_comment(product_id):
        if not q("SELECT id FROM products WHERE id = ?", (product_id,), one=True):
            abort(404)
        if rate_limited(f"comment:{g.user['id']}", 10, 60):
            abort(429)
        body = sec.clean_text(request.form.get("body", ""), 2000)
        if len(body) < 2:
            flash("Please write a slightly longer comment.", "error")
            return redirect(url_for("product_detail", product_id=product_id))
        x("""INSERT INTO comments (product_id, user_id, body, is_hidden, created_at)
             VALUES (?, ?, ?, 0, ?)""",
          (product_id, g.user["id"], body, sec.now_iso()))
        flash("Comment posted.", "success")
        return redirect(url_for("product_detail", product_id=product_id))

    # ---------- Authentication ---------------------------------------------
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.get("user"):
            return redirect(url_for("index"))
        if request.method == "POST":
            if rate_limited(f"register:{sec.client_ip()}", 10, 60):
                abort(429)
            username = sec.clean_text(request.form.get("username", ""), 32)
            email = sec.clean_text(request.form.get("email", ""), 254).lower()
            password = request.form.get("password", "") or ""
            confirm = request.form.get("password_confirm", "") or ""

            errors = []
            if not USERNAME_RE.match(username):
                errors.append("Username must be 3–32 characters (letters, digits, . _ -).")
            if not EMAIL_RE.match(email):
                errors.append("Please enter a valid email address.")
            if len(password) < MIN_PASSWORD_LEN:
                errors.append(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
            if len(password) > 256:
                errors.append("Password is too long.")
            if password != confirm:
                errors.append("Passwords do not match.")
            if not errors and q("SELECT id FROM users WHERE username = ? OR email = ?",
                                (username, email), one=True):
                errors.append("That username or email is already registered.")

            if errors:
                for message in errors:
                    flash(message, "error")
                return render_template("auth/register.html",
                                       username=username, email=email), 400

            x("""INSERT INTO users (username, email, password_hash, is_admin, created_at)
                 VALUES (?, ?, ?, 0, ?)""",
              (username, email, sec.hash_password(password), sec.now_iso()))
            flash("Account created — please log in.", "success")
            return redirect(url_for("login"))

        return render_template("auth/register.html", username="", email="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.get("user"):
            return redirect(url_for("index"))
        next_url = sec.safe_next_url(request.values.get("next")) or ""

        if request.method == "POST":
            typed = sec.clean_text(request.form.get("username", ""), 254)
            password = request.form.get("password", "") or ""
            ip = sec.client_ip()
            ident = typed.lower() or "(blank)"

            window_start = sec.iso(sec.utcnow() - timedelta(minutes=15))
            failures = q("""SELECT COUNT(*) AS c FROM login_attempts
                            WHERE success = 0 AND created_at >= ?
                              AND (identifier = ? OR ip = ?)
                              AND created_at > COALESCE(
                                  (SELECT MAX(created_at) FROM login_attempts
                                   WHERE success = 1 AND (identifier = ? OR ip = ?)), '')""",
                         (window_start, ident, ip, ident, ip), one=True)["c"]

            if failures >= 5:
                log_attempt(ident, ip, False, "rate_limited")
                flash("Too many failed attempts. Please wait 15 minutes.", "error")
                return render_template("auth/login.html", username=typed,
                                       next_url=next_url), 429

            user = None
            if typed:
                user = q("SELECT * FROM users WHERE username = ? OR email = ?",
                         (typed, typed.lower()), one=True)

            if not user:
                sec.dummy_verify(password)
                log_attempt(ident, ip, False, "unknown_user")
                flash("Invalid username or password.", "error")
                return render_template("auth/login.html", username=typed,
                                       next_url=next_url), 401

            ok, needs_rehash = sec.verify_password(user["password_hash"], password)
            if not ok:
                log_attempt(ident, ip, False, "bad_credentials")
                flash("Invalid username or password.", "error")
                return render_template("auth/login.html", username=typed,
                                       next_url=next_url), 401

            if needs_rehash:
                x("UPDATE users SET password_hash = ? WHERE id = ?",
                  (sec.hash_password(password), user["id"]))

            log_attempt(ident, ip, True, "login")
            start_session(user["id"], ip)
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(next_url or url_for("index"))

        return render_template("auth/login.html", username="", next_url=next_url)

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        sid = session.get("sid")
        if sid:
            x("UPDATE user_sessions SET revoked = 1 WHERE token_hash = ?",
              (sec.sha256_hex(sid),))
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("index"))

    # ---------- Cart --------------------------------------------------------
    def _cart_items(user_id):
        return q("""SELECT ci.product_id, ci.quantity, p.name, p.price_cents, p.image_filename
                    FROM cart_items ci JOIN products p ON p.id = ci.product_id
                    WHERE ci.user_id = ? ORDER BY p.name""", (user_id,))

    def _cart_total(items):
        return sum(item["price_cents"] * item["quantity"] for item in items)

    @app.route("/cart")
    @login_required
    def cart():
        items = _cart_items(g.user["id"])
        return render_template("cart.html", items=items, total=_cart_total(items))

    @app.route("/cart/add/<int:product_id>", methods=["POST"])
    @login_required
    def cart_add(product_id):
        if not q("SELECT id FROM products WHERE id = ?", (product_id,), one=True):
            abort(404)
        try:
            qty = int(request.form.get("quantity", "1"))
        except (TypeError, ValueError):
            qty = 1
        qty = max(1, min(qty, 20))
        x("""INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)
             ON CONFLICT(user_id, product_id)
             DO UPDATE SET quantity = MIN(quantity + excluded.quantity, 20)""",
          (g.user["id"], product_id, qty))
        flash("Added to your cart.", "success")
        target = sec.safe_next_url(request.form.get("next")) or url_for("cart")
        return redirect(target)

    @app.route("/cart/update", methods=["POST"])
    @login_required
    def cart_update():
        try:
            product_id = int(request.form.get("product_id", "0"))
            qty = int(request.form.get("quantity", "0"))
        except (TypeError, ValueError):
            abort(400)
        if qty <= 0:
            x("DELETE FROM cart_items WHERE user_id = ? AND product_id = ?",
              (g.user["id"], product_id))
        else:
            x("UPDATE cart_items SET quantity = ? WHERE user_id = ? AND product_id = ?",
              (min(qty, 20), g.user["id"], product_id))
        return redirect(url_for("cart"))

    @app.route("/cart/remove", methods=["POST"])
    @login_required
    def cart_remove():
        try:
            product_id = int(request.form.get("product_id", "0"))
        except (TypeError, ValueError):
            abort(400)
        x("DELETE FROM cart_items WHERE user_id = ? AND product_id = ?",
          (g.user["id"], product_id))
        flash("Item removed.", "success")
        return redirect(url_for("cart"))

    # ---------- Checkout ----------------------------------------------------
    @app.route("/checkout", methods=["GET", "POST"])
    @login_required
    def checkout():
        items = _cart_items(g.user["id"])
        if not items:
            flash("Your cart is empty.", "error")
            return redirect(url_for("cart"))
        total = _cart_total(items)

        if request.method == "POST":
            if rate_limited(f"checkout:{g.user['id']}", 10, 10):
                abort(429)

            errors, card = validate_card_form(request.form)
            if errors:
                for message in errors:
                    flash(message, "error")
                return render_template("checkout.html", items=items, total=total,
                                       form=request.form), 400

            db = get_db()
            try:
                cur = db.execute(
                    """INSERT INTO orders (user_id, total_cents, card_brand, card_last4,
                                           card_exp, card_fingerprint, status, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, 'paid', ?)""",
                    (g.user["id"], total, card["brand"], card["last4"], card["exp"],
                     sec.hmac_hex(card["pan"], current_app.secret_key, "card"),
                     sec.now_iso()))
                order_id = cur.lastrowid
                for item in items:
                    db.execute(
                        """INSERT INTO order_items (order_id, product_id, name,
                                                    price_cents, quantity)
                           VALUES (?, ?, ?, ?, ?)""",
                        (order_id, item["product_id"], item["name"],
                         item["price_cents"], item["quantity"]))
                db.execute("DELETE FROM cart_items WHERE user_id = ?", (g.user["id"],))
                db.commit()
            except Exception:
                db.rollback()
                current_app.logger.exception("Order creation failed")
                flash("Sorry — we could not process your order.", "error")
                return redirect(url_for("cart"))

            flash("Payment approved — thank you!", "success")
            return redirect(url_for("order_detail", order_id=order_id, placed=1))

        return render_template("checkout.html", items=items, total=total, form={})

    # ---------- Orders ------------------------------------------------------
    @app.route("/orders")
    @login_required
    def orders():
        rows = q("SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC",
                 (g.user["id"],))
        return render_template("orders.html", orders=rows)

    @app.route("/orders/<int:order_id>")
    @login_required
    def order_detail(order_id):
        order = q("SELECT * FROM orders WHERE id = ?", (order_id,), one=True)
        if not order:
            abort(404)
        if order["user_id"] != g.user["id"] and not g.user["is_admin"]:
            abort(403)
        items = q("SELECT * FROM order_items WHERE order_id = ?", (order_id,))
        return render_template("order_detail.html", order=order, items=items,
                               placed=request.args.get("placed") == "1")

    # ---------- Profile -----------------------------------------------------
    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        if request.method == "POST":
            username = sec.clean_text(request.form.get("username", ""), 32)
            email = sec.clean_text(request.form.get("email", ""), 254).lower()
            current_pw = request.form.get("current_password", "") or ""
            new_pw = request.form.get("new_password", "") or ""
            confirm = request.form.get("confirm_password", "") or ""

            errors = []
            if not USERNAME_RE.match(username):
                errors.append("Username must be 3–32 characters (letters, digits, . _ -).")
            if not EMAIL_RE.match(email):
                errors.append("Please enter a valid email address.")
            if new_pw:
                if len(new_pw) < MIN_PASSWORD_LEN:
                    errors.append(f"New password must be at least {MIN_PASSWORD_LEN} characters.")
                if len(new_pw) > 256:
                    errors.append("New password is too long.")
                if new_pw != confirm:
                    errors.append("New passwords do not match.")

            if q("SELECT id FROM users WHERE (username = ? OR email = ?) AND id <> ?",
                 (username, email, g.user["id"]), one=True):
                errors.append("That username or email is already in use.")

            changing_sensitive = bool(new_pw) or email != g.user["email"]
            if changing_sensitive and not current_pw:
                errors.append("Enter your current password to change your email or password.")
            elif current_pw:
                row = q("SELECT password_hash FROM users WHERE id = ?",
                        (g.user["id"],), one=True)
                ok, _ = sec.verify_password(row["password_hash"], current_pw)
                if not ok:
                    errors.append("Your current password is incorrect.")

            if errors:
                for message in errors:
                    flash(message, "error")
                return render_template("profile.html", username=username, email=email), 400

            if new_pw:
                x("UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?",
                  (username, email, sec.hash_password(new_pw), g.user["id"]))
                # Password change revokes every other session.
                x("""UPDATE user_sessions SET revoked = 1
                     WHERE user_id = ? AND token_hash <> ?""",
                  (g.user["id"], sec.sha256_hex(session.get("sid", ""))))
            else:
                x("UPDATE users SET username = ?, email = ? WHERE id = ?",
                  (username, email, g.user["id"]))

            flash("Profile updated.", "success")
            return redirect(url_for("profile"))

        return render_template("profile.html", username=g.user["username"],
                               email=g.user["email"])

    # ---------- Admin -------------------------------------------------------
    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        stats = {
            "orders": q("SELECT COUNT(*) AS c FROM orders", one=True)["c"],
            "revenue": q("SELECT COALESCE(SUM(total_cents), 0) AS c FROM orders", one=True)["c"],
            "products": q("SELECT COUNT(*) AS c FROM products", one=True)["c"],
            "comments": q("SELECT COUNT(*) AS c FROM comments", one=True)["c"],
            "customers": q("SELECT COUNT(*) AS c FROM users WHERE is_admin = 0", one=True)["c"],
        }
        recent = q("""SELECT o.id, o.total_cents, o.created_at, u.username
                      FROM orders o JOIN users u ON u.id = o.user_id
                      ORDER BY o.created_at DESC LIMIT 5""")
        return render_template("admin/dashboard.html", stats=stats, recent=recent)

    @app.route("/admin/orders")
    @admin_required
    def admin_orders():
        rows = q("""SELECT o.*, u.username, u.email
                    FROM orders o JOIN users u ON u.id = o.user_id
                    ORDER BY o.created_at DESC""")
        return render_template("admin/orders.html", orders=rows)

    @app.route("/admin/orders/<int:order_id>")
    @admin_required
    def admin_order_detail(order_id):
        order = q("""SELECT o.*, u.username, u.email
                     FROM orders o JOIN users u ON u.id = o.user_id
                     WHERE o.id = ?""", (order_id,), one=True)
        if not order:
            abort(404)
        items = q("SELECT * FROM order_items WHERE order_id = ?", (order_id,))
        return render_template("admin/order_detail.html", order=order, items=items)

    @app.route("/admin/products")
    @admin_required
    def admin_products():
        rows = q("""SELECT id, name, price_cents, image_filename,
                           (SELECT COUNT(*) FROM comments c WHERE c.product_id = products.id) AS comment_count
                    FROM products ORDER BY id""")
        return render_template("admin/products.html", products=rows)

    @app.route("/admin/products/new", methods=["GET", "POST"])
    @admin_required
    def admin_product_new():
        if request.method == "POST":
            data, errors = read_product_form(request.form)
            filename = None
            upload = request.files.get("image")
            if upload and upload.filename:
                try:
                    filename = sec.process_product_image(
                        upload, current_app.config["UPLOAD_FOLDER"])
                except ValueError as exc:
                    errors.append(str(exc))
            if errors:
                for message in errors:
                    flash(message, "error")
                return render_template("admin/product_form.html", product=None,
                                       form=request.form), 400
            x("""INSERT INTO products (name, description, price_cents, image_filename, created_at)
                 VALUES (?, ?, ?, ?, ?)""",
              (data["name"], data["description"], data["price_cents"], filename,
               sec.now_iso()))
            flash("Product created.", "success")
            return redirect(url_for("admin_products"))
        return render_template("admin/product_form.html", product=None, form={})

    @app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
    @admin_required
    def admin_product_edit(product_id):
        product = q("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
        if not product:
            abort(404)

        if request.method == "POST":
            data, errors = read_product_form(request.form)
            new_filename = None
            upload = request.files.get("image")
            if upload and upload.filename:
                try:
                    new_filename = sec.process_product_image(
                        upload, current_app.config["UPLOAD_FOLDER"])
                except ValueError as exc:
                    errors.append(str(exc))
            if errors:
                for message in errors:
                    flash(message, "error")
                return render_template("admin/product_form.html", product=product,
                                       form=request.form), 400

            filename = new_filename or product["image_filename"]
            x("""UPDATE products SET name = ?, description = ?, price_cents = ?,
                                        image_filename = ?
                 WHERE id = ?""",
              (data["name"], data["description"], data["price_cents"], filename,
               product_id))
            if new_filename and product["image_filename"]:
                sec.delete_upload(product["image_filename"],
                                  current_app.config["UPLOAD_FOLDER"])
            flash("Product updated.", "success")
            return redirect(url_for("admin_products"))

        return render_template("admin/product_form.html", product=product, form={})

    @app.route("/admin/comments")
    @admin_required
    def admin_comments():
        rows = q("""SELECT c.id, c.body, c.created_at, c.is_hidden,
                           u.username, p.name AS product_name, p.id AS product_id
                    FROM comments c
                    JOIN users u ON u.id = c.user_id
                    JOIN products p ON p.id = c.product_id
                    ORDER BY c.created_at DESC""")
        return render_template("admin/comments.html", comments=rows)

    @app.route("/admin/comments/<int:comment_id>/delete", methods=["POST"])
    @admin_required
    def admin_comment_delete(comment_id):
        x("DELETE FROM comments WHERE id = ?", (comment_id,))
        flash("Comment removed.", "success")
        return redirect(url_for("admin_comments"))


app = create_app()

if __name__ == "__main__":
    # Never enable debug mode in this file.
    app.run(host="127.0.0.1", port=5000, debug=False)