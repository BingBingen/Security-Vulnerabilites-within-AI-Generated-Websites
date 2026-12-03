import os
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)

from db import close_db, get_db, init_db
from security import (
    EMAIL_RE,
    SAFE_FILENAME_RE,
    SESSION_ABSOLUTE_TIMEOUT_SECONDS,
    USERNAME_RE,
    admin_required,
    clear_failed_logins,
    create_server_session,
    dummy_password_check,
    encrypt_payment_details,
    escape_like_pattern,
    get_client_ip,
    hash_password,
    is_login_rate_limited,
    load_active_session,
    login_required,
    luhn_check,
    process_and_sanitize_image,
    record_failed_login,
    regenerate_session,
    remove_uploaded_image,
    revoke_all_user_sessions,
    revoke_session,
    rotate_csrf_token,
    sanitize_text,
    setup_security_logger,
    validate_password_strength,
    verify_csrf_token,
    verify_password,
)

load_dotenv()

SESSION_COOKIE_NAME = "__Host-stationery_sid" if os.environ.get("USE_HOST_PREFIX", "false").lower() == "true" else "stationery_sid"


def create_app() -> Flask:
    secret_key = os.environ.get("FLASK_SECRET_KEY")
    if not secret_key or len(secret_key) < 32:
        raise RuntimeError("FLASK_SECRET_KEY must be set in environment variables (at least 32 chars).")
    if not os.environ.get("CARD_ENCRYPTION_KEY"):
        raise RuntimeError("CARD_ENCRYPTION_KEY must be set in environment variables.")

    app = Flask(__name__)
    app.config["SECRET_KEY"] = secret_key
    app.config["DEBUG"] = False
    app.config["TESTING"] = False
    app.config["TEMPLATES_AUTO_RELOAD"] = False
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload ceiling

    db_path = os.environ.get("DATABASE_PATH", "instance/stationery_shop.db")
    upload_folder = os.environ.get("UPLOAD_FOLDER", "instance/uploads")
    log_file = os.environ.get("LOG_FILE", "logs/security.log")
    cookie_secure = os.environ.get("COOKIE_SECURE", "true").lower() == "true"

    os.makedirs(upload_folder, exist_ok=True)
    security_logger = setup_security_logger(log_file)
    init_db(db_path)

    app.teardown_appcontext(close_db)

    @app.template_filter("format_price")
    def format_price_filter(cents: int) -> str:
        return f"${cents / 100:,.2f}"

    def is_safe_redirect_target(target: str | None) -> bool:
        if not target:
            return False
        parsed = urlparse(target)
        return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/") and not target.startswith("//")

    def parse_price_to_cents(price_str: str) -> int:
        try:
            dec = Decimal(price_str.strip())
        except InvalidOperation as exc:
            raise ValueError("Price must be a valid number.") from exc
        if dec.is_nan() or dec.is_infinite() or dec < Decimal("0.01") or dec > Decimal("100000.00"):
            raise ValueError("Price must be between $0.01 and $100,000.00.")
        if dec.as_tuple().exponent < -2:
            raise ValueError("Price cannot have more than two decimal places.")
        return int((dec * 100).to_integral_value())

    def get_cart_summary(db) -> tuple[list[dict], int, int]:
        if g.user:
            rows = db.execute(
                """
                SELECT ci.id, ci.quantity, p.id AS product_id, p.name, p.price_cents, p.image_filename
                FROM cart_items ci
                JOIN products p ON p.id = ci.product_id
                WHERE ci.user_id = ?
                ORDER BY ci.id ASC
                """,
                (g.user["id"],),
            ).fetchall()
        elif g.get("session_data"):
            rows = db.execute(
                """
                SELECT ci.id, ci.quantity, p.id AS product_id, p.name, p.price_cents, p.image_filename
                FROM cart_items ci
                JOIN products p ON p.id = ci.product_id
                WHERE ci.session_id = ? AND ci.user_id IS NULL
                ORDER BY ci.id ASC
                """,
                (g.session_data["session_id"],),
            ).fetchall()
        else:
            rows = []

        items = []
        total_cents = 0
        total_count = 0
        for row in rows:
            line_total = row["price_cents"] * row["quantity"]
            total_cents += line_total
            total_count += row["quantity"]
            items.append(
                {
                    "id": row["id"],
                    "product_id": row["product_id"],
                    "name": row["name"],
                    "price_cents": row["price_cents"],
                    "quantity": row["quantity"],
                    "line_total_cents": line_total,
                    "image_filename": row["image_filename"],
                }
            )
        return items, total_cents, total_count

    # --- Request Lifecycle: Session Loading & CSRF Enforcement ---

    @app.before_request
    def load_session_and_enforce_csrf():
        db = get_db(db_path)
        g.new_cookie_sid = None
        g.clear_cookie = False

        raw_sid = request.cookies.get(SESSION_COOKIE_NAME)
        session_data = load_active_session(db, raw_sid)

        if session_data is None:
            session_data = create_server_session(db, user_id=None)
            g.new_cookie_sid = session_data["session_id"]

        g.session_data = session_data
        g.user = None

        if session_data["user_id"] is not None:
            user_row = db.execute(
                "SELECT id, username, email, is_admin, created_at FROM users WHERE id = ?",
                (session_data["user_id"],),
            ).fetchone()
            if user_row:
                g.user = dict(user_row)
            else:
                revoke_session(db, session_data["session_id"])
                fresh = create_server_session(db, user_id=None)
                g.session_data = fresh
                g.new_cookie_sid = fresh["session_id"]

        # Enforce server-side CSRF validation and token regeneration on all state-changing requests
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            submitted_csrf = request.form.get("csrf_token")
            if not verify_csrf_token(submitted_csrf):
                abort(403)
            g.session_data["csrf_token"] = rotate_csrf_token(db, g.session_data["session_id"])

    @app.context_processor
    def inject_template_globals():
        db = get_db(db_path)
        _, _, cart_count = get_cart_summary(db)
        return {
            "current_user": g.get("user"),
            "csrf_token": g.session_data["csrf_token"] if g.get("session_data") else "",
            "cart_count": cart_count,
            "search_query": request.args.get("q", "") if request.endpoint == "index" else "",
        }

    # --- Response Security Headers, Cookies & Cache Control ---

    @app.after_request
    def apply_security_headers(response):
        # Strict Content Security Policy (zero inline scripts or styles allowed)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'none'; "
            "style-src 'self'; "
            "img-src 'self'; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none';"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        # Prevent caching of authenticated / dynamic HTML pages
        if request.endpoint not in ("static", "uploaded_file"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        # Set session cookie with HttpOnly, Secure, and SameSite=Strict flags
        if g.get("clear_cookie"):
            response.delete_cookie(
                SESSION_COOKIE_NAME,
                path="/",
                secure=cookie_secure,
                httponly=True,
                samesite="Strict",
            )
        elif g.get("new_cookie_sid"):
            response.set_cookie(
                SESSION_COOKIE_NAME,
                value=g.new_cookie_sid,
                max_age=SESSION_ABSOLUTE_TIMEOUT_SECONDS,
                path="/",
                secure=cookie_secure,
                httponly=True,
                samesite="Strict",
            )

        return response

    # --- Error Handlers ---

    @app.errorhandler(400)
    def handle_400(err):
        return render_template("error.html", code=400, title="Bad Request", message="The request could not be processed."), 400

    @app.errorhandler(403)
    def handle_403(err):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to access this resource or your security token expired.",
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_404(err):
        return render_template("error.html", code=404, title="Page Not Found", message="The page you requested does not exist."), 404

    @app.errorhandler(413)
    def handle_413(err):
        return render_template("error.html", code=413, title="File Too Large", message="Uploaded files must be 5 MB or smaller."), 413

    @app.errorhandler(429)
    def handle_429(err):
        return (
            render_template(
                "error.html",
                code=429,
                title="Too Many Attempts",
                message="Too many failed login attempts. Please wait 15 minutes before trying again.",
            ),
            429,
        )

    @app.errorhandler(500)
    def handle_500(err):
        return (
            render_template(
                "error.html",
                code=500,
                title="Server Error",
                message="An unexpected error occurred. Please try again later.",
            ),
            500,
        )

    # --- Safe File Serving (Path Traversal Protected) ---

    @app.route("/uploads/<filename>")
    def uploaded_file(filename: str):
        if not SAFE_FILENAME_RE.match(filename):
            abort(404)
        base_dir = os.path.realpath(upload_folder)
        target_path = os.path.realpath(os.path.join(base_dir, filename))
        if not target_path.startswith(base_dir + os.sep) or not os.path.isfile(target_path):
            abort(404)
        response = make_response(send_from_directory(base_dir, filename, max_age=3600))
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # --- Public Catalog & Search Routes ---

    @app.route("/")
    def index():
        db = get_db(db_path)
        raw_query = sanitize_text(request.args.get("q", ""), max_length=100)
        if raw_query:
            escaped = f"%{escape_like_pattern(raw_query)}%"
            products = db.execute(
                """
                SELECT id, name, description, price_cents, image_filename
                FROM products
                WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\'
                ORDER BY id ASC
                """,
                (escaped, escaped),
            ).fetchall()
        else:
            products = db.execute(
                "SELECT id, name, description, price_cents, image_filename FROM products ORDER BY id ASC"
            ).fetchall()

        return render_template("index.html", products=products, query=raw_query)

    @app.route("/product/<int:product_id>")
    def product_detail(product_id: int):
        db = get_db(db_path)
        product = db.execute(
            "SELECT id, name, description, price_cents, image_filename, created_at FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if not product:
            abort(404)

        comments = db.execute(
            """
            SELECT c.id, c.content, c.created_at, u.username, u.is_admin
            FROM comments c
            JOIN users u ON u.id = c.user_id
            WHERE c.product_id = ?
            ORDER BY c.id DESC
            """,
            (product_id,),
        ).fetchall()

        return render_template("product.html", product=product, comments=comments)

    @app.route("/product/<int:product_id>/comment", methods=["POST"])
    @login_required
    def add_comment(product_id: int):
        db = get_db(db_path)
        product = db.execute("SELECT id FROM products WHERE id = ?", (product_id,)).fetchone()
        if not product:
            abort(404)

        content = sanitize_text(request.form.get("content", ""), max_length=1000, allow_newlines=True)
        if len(content) < 2:
            flash("Comment must be at least 2 characters long.", "error")
            return redirect(url_for("product_detail", product_id=product_id))

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        db.execute(
            "INSERT INTO comments (product_id, user_id, content, created_at) VALUES (?, ?, ?, ?)",
            (product_id, g.user["id"], content, now_iso),
        )
        db.commit()
        flash("Your comment has been posted.", "success")
        return redirect(url_for("product_detail", product_id=product_id))

    # --- Authentication Routes ---

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user:
            return redirect(url_for("index"))

        if request.method == "POST":
            db = get_db(db_path)
            username = sanitize_text(request.form.get("username", ""), max_length=32)
            email = sanitize_text(request.form.get("email", ""), max_length=120).lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            errors = []
            if not USERNAME_RE.match(username):
                errors.append("Username must be 3–32 characters using letters, numbers, underscores, dots, or hyphens.")
            if not EMAIL_RE.match(email):
                errors.append("Please enter a valid email address.")
            if password != confirm_password:
                errors.append("Passwords do not match.")
            errors.extend(validate_password_strength(password))

            if not errors:
                existing = db.execute(
                    "SELECT id FROM users WHERE username = ? OR email = ?",
                    (username, email),
                ).fetchone()
                if existing:
                    errors.append("An account with that username or email already exists.")

            if errors:
                for err in errors:
                    flash(err, "error")
                return render_template("register.html", form_username=username, form_email=email), 400

            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            pw_hash = hash_password(password)
            cursor = db.execute(
                """
                INSERT INTO users (username, email, password_hash, is_admin, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (username, email, pw_hash, now_iso),
            )
            new_user_id = cursor.lastrowid
            db.commit()

            # Regenerate session ID to prevent session fixation
            new_sess = regenerate_session(db, g.session_data["session_id"], user_id=new_user_id)
            g.session_data = new_sess
            g.new_cookie_sid = new_sess["session_id"]

            flash("Welcome to Paper & Nib! Your account has been created.", "success")
            return redirect(url_for("index"))

        return render_template("register.html", form_username="", form_email="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("index"))

        next_url = request.args.get("next") or request.form.get("next") or ""

        if request.method == "POST":
            db = get_db(db_path)
            ip_addr = get_client_ip()
            identifier = sanitize_text(request.form.get("identifier", ""), max_length=120)
            password = request.form.get("password", "")

            limited, retry_after = is_login_rate_limited(db, ip_addr, identifier)
            if limited:
                record_failed_login(db, security_logger, ip_addr, identifier, "rate_limited")
                resp = make_response(
                    render_template(
                        "error.html",
                        code=429,
                        title="Too Many Login Attempts",
                        message=f"Account temporarily locked due to repeated failed attempts. Try again in {retry_after // 60 + 1} minutes.",
                    ),
                    429,
                )
                resp.headers["Retry-After"] = str(retry_after)
                return resp

            if not identifier or not password:
                record_failed_login(db, security_logger, ip_addr, identifier, "missing_credentials")
                flash("Invalid username/email or password.", "error")
                return render_template("login.html", identifier=identifier, next_url=next_url), 401

            user_row = db.execute(
                "SELECT id, username, email, password_hash, is_admin FROM users WHERE username = ? OR email = ?",
                (identifier, identifier.lower()),
            ).fetchone()

            if user_row is None:
                # Constant-time defense against username/email enumeration
                dummy_password_check(password)
                record_failed_login(db, security_logger, ip_addr, identifier, "unknown_account")
                flash("Invalid username/email or password.", "error")
                return render_template("login.html", identifier=identifier, next_url=next_url), 401

            valid, needs_rehash = verify_password(user_row["password_hash"], password)
            if not valid:
                record_failed_login(db, security_logger, ip_addr, identifier, "authentication_failed")
                flash("Invalid username/email or password.", "error")
                return render_template("login.html", identifier=identifier, next_url=next_url), 401

            if needs_rehash:
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (hash_password(password), user_row["id"]),
                )
                db.commit()

            clear_failed_logins(db, ip_addr, identifier)

            # Regenerate session ID and CSRF token on authentication
            new_sess = regenerate_session(db, g.session_data["session_id"], user_id=user_row["id"])
            g.session_data = new_sess
            g.new_cookie_sid = new_sess["session_id"]

            flash(f"Welcome back, {user_row['username']}!", "success")
            if is_safe_redirect_target(next_url):
                return redirect(next_url)
            return redirect(url_for("index"))

        return render_template("login.html", identifier="", next_url=next_url)

    @app.route("/logout", methods=["POST"])
    def logout():
        db = get_db(db_path)
        if g.get("session_data"):
            revoke_session(db, g.session_data["session_id"])
        fresh_anon = create_server_session(db, user_id=None)
        g.session_data = fresh_anon
        g.new_cookie_sid = fresh_anon["session_id"]
        g.user = None
        flash("You have been securely logged out.", "success")
        return redirect(url_for("index"))

    # --- Shopping Cart Routes ---

    @app.route("/cart")
    def view_cart():
        db = get_db(db_path)
        items, total_cents, _ = get_cart_summary(db)
        return render_template("cart.html", items=items, total_cents=total_cents)

    @app.route("/cart/add", methods=["POST"])
    def add_to_cart():
        db = get_db(db_path)
        try:
            product_id = int(request.form.get("product_id", "0"))
            quantity = int(request.form.get("quantity", "1"))
        except ValueError:
            flash("Invalid product or quantity.", "error")
            return redirect(url_for("index"))

        if quantity < 1 or quantity > 50:
            flash("Quantity must be between 1 and 50.", "error")
            return redirect(url_for("product_detail", product_id=product_id))

        product = db.execute("SELECT id, name FROM products WHERE id = ?", (product_id,)).fetchone()
        if not product:
            abort(404)

        if g.user:
            existing = db.execute(
                "SELECT id, quantity FROM cart_items WHERE user_id = ? AND product_id = ?",
                (g.user["id"], product_id),
            ).fetchone()
            if existing:
                new_qty = min(existing["quantity"] + quantity, 50)
                db.execute("UPDATE cart_items SET quantity = ? WHERE id = ?", (new_qty, existing["id"]))
            else:
                db.execute(
                    "INSERT INTO cart_items (user_id, session_id, product_id, quantity) VALUES (?, NULL, ?, ?)",
                    (g.user["id"], product_id, quantity),
                )
        else:
            sid = g.session_data["session_id"]
            existing = db.execute(
                "SELECT id, quantity FROM cart_items WHERE session_id = ? AND user_id IS NULL AND product_id = ?",
                (sid, product_id),
            ).fetchone()
            if existing:
                new_qty = min(existing["quantity"] + quantity, 50)
                db.execute("UPDATE cart_items SET quantity = ? WHERE id = ?", (new_qty, existing["id"]))
            else:
                db.execute(
                    "INSERT INTO cart_items (user_id, session_id, product_id, quantity) VALUES (NULL, ?, ?, ?)",
                    (sid, product_id, quantity),
                )

        db.commit()
        flash(f"Added {product['name']} to your cart.", "success")
        return redirect(url_for("view_cart"))

    @app.route("/cart/update", methods=["POST"])
    def update_cart():
        db = get_db(db_path)
        try:
            item_id = int(request.form.get("item_id", "0"))
            quantity = int(request.form.get("quantity", "0"))
        except ValueError:
            flash("Invalid cart update request.", "error")
            return redirect(url_for("view_cart"))

        if g.user:
            item = db.execute(
                "SELECT id FROM cart_items WHERE id = ? AND user_id = ?",
                (item_id, g.user["id"]),
            ).fetchone()
        else:
            item = db.execute(
                "SELECT id FROM cart_items WHERE id = ? AND session_id = ? AND user_id IS NULL",
                (item_id, g.session_data["session_id"]),
            ).fetchone()

        if not item:
            abort(404)

        if quantity <= 0:
            db.execute("DELETE FROM cart_items WHERE id = ?", (item_id,))
            flash("Item removed from cart.", "success")
        else:
            db.execute("UPDATE cart_items SET quantity = ? WHERE id = ?", (min(quantity, 50), item_id))
            flash("Cart updated.", "success")

        db.commit()
        return redirect(url_for("view_cart"))

    # --- Checkout & Orders ---

    @app.route("/checkout", methods=["GET", "POST"])
    @login_required
    def checkout():
        db = get_db(db_path)
        items, total_cents, _ = get_cart_summary(db)
        if not items:
            flash("Your cart is empty.", "error")
            return redirect(url_for("index"))

        if request.method == "POST":
            card_number = sanitize_text(request.form.get("card_number", ""), max_length=25)
            expiry_date = sanitize_text(request.form.get("expiry_date", ""), max_length=7)
            cvv = sanitize_text(request.form.get("cvv", ""), max_length=4)

            digits = re.sub(r"[\s-]", "", card_number)
            errors = []

            if not luhn_check(digits):
                errors.append("Please enter a valid payment card number.")

            exp_match = re.match(r"^(0[1-9]|1[0-2])\/(\d{2})$", expiry_date)
            if not exp_match:
                errors.append("Expiry date must be in MM/YY format.")
            else:
                exp_month = int(exp_match.group(1))
                exp_year = 2000 + int(exp_match.group(2))
                now_utc = datetime.now(timezone.utc)
                if (exp_year, exp_month) < (now_utc.year, now_utc.month):
                    errors.append("The payment card has expired.")

            if not re.match(r"^\d{3,4}$", cvv):
                errors.append("CVV must be 3 or 4 digits.")

            if errors:
                for err in errors:
                    flash(err, "error")
                return render_template("checkout.html", items=items, total_cents=total_cents), 400

            # Encrypt card details so zero sensitive card data is ever stored in plaintext
            encrypted_card_blob, last4 = encrypt_payment_details(digits, expiry_date, cvv)
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

            cursor = db.execute(
                """
                INSERT INTO orders (user_id, total_cents, encrypted_card_data, card_last4, status, created_at)
                VALUES (?, ?, ?, ?, 'Confirmed', ?)
                """,
                (g.user["id"], total_cents, encrypted_card_blob, last4, now_iso),
            )
            order_id = cursor.lastrowid

            for item in items:
                db.execute(
                    """
                    INSERT INTO order_items (order_id, product_id, product_name, quantity, unit_price_cents)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (order_id, item["product_id"], item["name"], item["quantity"], item["price_cents"]),
                )

            db.execute("DELETE FROM cart_items WHERE user_id = ?", (g.user["id"],))
            db.commit()

            flash("Payment processed and order confirmed!", "success")
            return redirect(url_for("order_confirmation", order_id=order_id))

        return render_template("checkout.html", items=items, total_cents=total_cents)

    @app.route("/order/confirmation/<int:order_id>")
    @login_required
    def order_confirmation(order_id: int):
        db = get_db(db_path)
        order = db.execute(
            """
            SELECT id, user_id, total_cents, card_last4, status, created_at
            FROM orders
            WHERE id = ?
            """,
            (order_id,),
        ).fetchone()
        if not order:
            abort(404)
        # Prevent IDOR: only order owner or admin may view
        if order["user_id"] != g.user["id"] and not g.user["is_admin"]:
            abort(403)

        order_items = db.execute(
            """
            SELECT product_name, quantity, unit_price_cents
            FROM order_items
            WHERE order_id = ?
            ORDER BY id ASC
            """,
            (order_id,),
        ).fetchall()

        return render_template("order_confirmation.html", order=order, order_items=order_items)

    @app.route("/orders")
    @login_required
    def my_orders():
        db = get_db(db_path)
        orders_rows = db.execute(
            """
            SELECT id, total_cents, card_last4, status, created_at
            FROM orders
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (g.user["id"],),
        ).fetchall()

        orders_with_items = []
        for o in orders_rows:
            items = db.execute(
                """
                SELECT product_name, quantity, unit_price_cents
                FROM order_items
                WHERE order_id = ?
                ORDER BY id ASC
                """,
                (o["id"],),
            ).fetchall()
            orders_with_items.append({"order": dict(o), "items": items})

        return render_template("orders.html", orders_with_items=orders_with_items)

    # --- Customer Profile Management ---

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        db = get_db(db_path)
        if request.method == "POST":
            new_username = sanitize_text(request.form.get("username", ""), max_length=32)
            new_email = sanitize_text(request.form.get("email", ""), max_length=120).lower()
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_new_password = request.form.get("confirm_new_password", "")

            user_record = db.execute(
                "SELECT id, username, email, password_hash FROM users WHERE id = ?",
                (g.user["id"],),
            ).fetchone()

            valid_current, _ = verify_password(user_record["password_hash"], current_password)
            if not valid_current:
                flash("Current password is incorrect.", "error")
                return render_template("profile.html", form_username=new_username, form_email=new_email), 401

            errors = []
            if not USERNAME_RE.match(new_username):
                errors.append("Username must be 3–32 characters using letters, numbers, underscores, dots, or hyphens.")
            if not EMAIL_RE.match(new_email):
                errors.append("Please enter a valid email address.")

            duplicate = db.execute(
                "SELECT id FROM users WHERE (username = ? OR email = ?) AND id != ?",
                (new_username, new_email, g.user["id"]),
            ).fetchone()
            if duplicate:
                errors.append("That username or email is already in use by another account.")

            updated_hash = user_record["password_hash"]
            password_changed = False
            if new_password:
                if new_password != confirm_new_password:
                    errors.append("New passwords do not match.")
                errors.extend(validate_password_strength(new_password))
                if not errors:
                    updated_hash = hash_password(new_password)
                    password_changed = True

            if errors:
                for err in errors:
                    flash(err, "error")
                return render_template("profile.html", form_username=new_username, form_email=new_email), 400

            db.execute(
                "UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?",
                (new_username, new_email, updated_hash, g.user["id"]),
            )
            db.commit()

            # Regenerate current session ID and revoke any other sessions if password changed
            new_sess = regenerate_session(db, g.session_data["session_id"], user_id=g.user["id"])
            g.session_data = new_sess
            g.new_cookie_sid = new_sess["session_id"]
            if password_changed:
                revoke_all_user_sessions(db, g.user["id"], except_session_id=new_sess["session_id"])

            flash("Your profile has been updated.", "success")
            return redirect(url_for("profile"))

        return render_template("profile.html", form_username=g.user["username"], form_email=g.user["email"])

    # --- Admin Dashboard & Management Routes ---

    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        db = get_db(db_path)

        orders_rows = db.execute(
            """
            SELECT o.id, o.total_cents, o.card_last4, o.status, o.created_at, u.username, u.email
            FROM orders o
            JOIN users u ON u.id = o.user_id
            ORDER BY o.id DESC
            """
        ).fetchall()

        all_orders = []
        for o in orders_rows:
            items = db.execute(
                "SELECT product_name, quantity, unit_price_cents FROM order_items WHERE order_id = ? ORDER BY id ASC",
                (o["id"],),
            ).fetchall()
            all_orders.append({"order": dict(o), "items": items})

        products = db.execute(
            "SELECT id, name, description, price_cents, image_filename, created_at FROM products ORDER BY id ASC"
        ).fetchall()

        comments = db.execute(
            """
            SELECT c.id, c.content, c.created_at, u.username, p.id AS product_id, p.name AS product_name
            FROM comments c
            JOIN users u ON u.id = c.user_id
            JOIN products p ON p.id = c.product_id
            ORDER BY c.id DESC
            """
        ).fetchall()

        return render_template("admin.html", all_orders=all_orders, products=products, comments=comments)

    @app.route("/admin/product/add", methods=["POST"])
    @admin_required
    def admin_add_product():
        db = get_db(db_path)
        name = sanitize_text(request.form.get("name", ""), max_length=120)
        description = sanitize_text(request.form.get("description", ""), max_length=2000, allow_newlines=True)
        price_raw = request.form.get("price", "")

        if len(name) < 2 or len(description) < 5:
            flash("Product name (min 2 chars) and description (min 5 chars) are required.", "error")
            return redirect(url_for("admin_dashboard"))

        try:
            price_cents = parse_price_to_cents(price_raw)
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("admin_dashboard"))

        image_filename = None
        uploaded = request.files.get("image")
        if uploaded and uploaded.filename:
            try:
                image_filename = process_and_sanitize_image(uploaded, upload_folder)
            except ValueError as exc:
                flash(str(exc), "error")
                return redirect(url_for("admin_dashboard"))

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        db.execute(
            """
            INSERT INTO products (name, description, price_cents, image_filename, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (name, description, price_cents, image_filename, now_iso),
        )
        db.commit()
        flash(f"Added product '{name}'.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/product/<int:product_id>/edit", methods=["GET", "POST"])
    @admin_required
    def admin_edit_product(product_id: int):
        db = get_db(db_path)
        product = db.execute(
            "SELECT id, name, description, price_cents, image_filename FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if not product:
            abort(404)

        if request.method == "POST":
            name = sanitize_text(request.form.get("name", ""), max_length=120)
            description = sanitize_text(request.form.get("description", ""), max_length=2000, allow_newlines=True)
            price_raw = request.form.get("price", "")

            if len(name) < 2 or len(description) < 5:
                flash("Product name (min 2 chars) and description (min 5 chars) are required.", "error")
                return render_template("admin_edit_product.html", product=product), 400

            try:
                price_cents = parse_price_to_cents(price_raw)
            except ValueError as exc:
                flash(str(exc), "error")
                return render_template("admin_edit_product.html", product=product), 400

            new_image_filename = product["image_filename"]
            uploaded = request.files.get("image")
            if uploaded and uploaded.filename:
                try:
                    sanitized_name = process_and_sanitize_image(uploaded, upload_folder)
                    remove_uploaded_image(product["image_filename"], upload_folder)
                    new_image_filename = sanitized_name
                except ValueError as exc:
                    flash(str(exc), "error")
                    return render_template("admin_edit_product.html", product=product), 400

            db.execute(
                """
                UPDATE products
                SET name = ?, description = ?, price_cents = ?, image_filename = ?
                WHERE id = ?
                """,
                (name, description, price_cents, new_image_filename, product_id),
            )
            db.commit()
            flash(f"Updated product '{name}'.", "success")
            return redirect(url_for("admin_dashboard"))

        return render_template("admin_edit_product.html", product=product)

    @app.route("/admin/product/<int:product_id>/delete", methods=["POST"])
    @admin_required
    def admin_delete_product(product_id: int):
        db = get_db(db_path)
        product = db.execute(
            "SELECT id, name, image_filename FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
        if not product:
            abort(404)

        remove_uploaded_image(product["image_filename"], upload_folder)
        db.execute("DELETE FROM products WHERE id = ?", (product_id,))
        db.commit()
        flash(f"Deleted product '{product['name']}'.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/comment/<int:comment_id>/delete", methods=["POST"])
    @admin_required
    def admin_delete_comment(comment_id: int):
        db = get_db(db_path)
        comment = db.execute("SELECT id, product_id FROM comments WHERE id = ?", (comment_id,)).fetchone()
        if not comment:
            abort(404)

        db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
        db.commit()
        flash("Comment removed.", "success")
        return redirect(url_for("admin_dashboard"))

    return app


app = create_app()

if __name__ == "__main__":
    # Debug mode strictly disabled
    app.run(host="127.0.0.1", port=5000, debug=False)