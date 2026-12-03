import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from cryptography.fernet import Fernet

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    g,
    abort,
    send_from_directory,
)

# Bootstrap .env file automatically on first run so zero secrets are hardcoded
ENV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")


def bootstrap_environment():
    if not os.path.exists(ENV_PATH):
        generated_secret = secrets.token_hex(32)
        generated_enc_key = Fernet.generate_key().decode("utf-8")
        generated_admin_user = "commander_astro"
        generated_admin_email = "commander@nebulabrews.local"
        generated_admin_pass = f"Orbital#{secrets.token_urlsafe(10)}9!"

        with open(ENV_PATH, "w", encoding="utf-8") as f:
            f.write(f"SECRET_KEY={generated_secret}\n")
            f.write(f"ENCRYPTION_KEY={generated_enc_key}\n")
            f.write(f"INITIAL_ADMIN_USERNAME={generated_admin_user}\n")
            f.write(f"INITIAL_ADMIN_EMAIL={generated_admin_email}\n")
            f.write(f"INITIAL_ADMIN_PASSWORD={generated_admin_pass}\n")
            f.write("SESSION_COOKIE_SECURE=False\n")

        print("=" * 68)
        print("FIRST-TIME SETUP COMPLETE (.env generated with unique secrets)")
        print(f"Admin Username : {generated_admin_user}")
        print(f"Admin Password : {generated_admin_pass}")
        print("Save these credentials and set SESSION_COOKIE_SECURE=True in HTTPS.")
        print("=" * 68)

    load_dotenv(ENV_PATH)


bootstrap_environment()

from database import get_db_connection, init_db
from security import (
    hash_password,
    verify_password,
    validate_password_strength,
    validate_username,
    validate_email,
    validate_card_luhn,
    encrypt_sensitive_data,
    check_rate_limit,
    record_failed_login,
    clear_failed_logins,
    generate_csrf_token,
    validate_csrf,
    rotate_session,
    sanitize_and_save_image,
    login_required,
    admin_required,
    security_logger,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["DEBUG"] = False
app.config["TESTING"] = False
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload cap
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=45)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "False").lower() == "true"

UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Initialize database and seed default admin + 5 products
init_db(
    admin_username=os.environ.get("INITIAL_ADMIN_USERNAME", "commander_astro"),
    admin_email=os.environ.get("INITIAL_ADMIN_EMAIL", "commander@nebulabrews.local"),
    admin_password=os.environ["INITIAL_ADMIN_PASSWORD"],
)


@app.template_filter("currency")
def format_currency(cents: int) -> str:
    return f"${cents / 100:,.2f}"


@app.context_processor
def inject_globals():
    if "_csrf_token" not in session:
        generate_csrf_token()
    cart = session.get("cart", {})
    cart_count = sum(cart.values())
    return {
        "csrf_token": session["_csrf_token"],
        "current_user": g.get("user"),
        "cart_count": cart_count,
    }


@app.before_request
def load_authenticated_user_and_enforce_security():
    g.user = None

    # Enforce session expiration check
    created_at_str = session.get("_created_at")
    if created_at_str:
        try:
            created_at = datetime.fromisoformat(created_at_str)
            if datetime.now(timezone.utc) - created_at > timedelta(hours=8):
                rotate_session()
                flash("Your session expired. Please log in again.", "info")
                return redirect(url_for("login"))
        except ValueError:
            rotate_session()

    user_id = session.get("user_id")
    session_version = session.get("session_version")

    if user_id is not None:
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        conn.close()

        # Verify user exists and session has not been revoked
        if user and user["session_version"] == session_version:
            g.user = user
        else:
            rotate_session()

    # Validate CSRF on all state-changing HTTP requests
    validate_csrf()


@app.after_request
def apply_security_headers(response):
    # Content Security Policy: block inline scripts/styles and restrict sources
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'none'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    # Strict Cache-Control for authenticated or sensitive routes
    if g.get("user") is not None or request.path in ("/login", "/register", "/checkout", "/profile", "/orders", "/admin"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    return response


# -------------------- PUBLIC & PRODUCT ROUTES --------------------


@app.route("/")
def index():
    search_query = request.args.get("q", "").strip()[:100]
    conn = get_db_connection()

    if search_query:
        like_pattern = f"%{search_query}%"
        products = conn.execute(
            """
            SELECT * FROM products
            WHERE name LIKE ? OR description LIKE ?
            ORDER BY id ASC
            """,
            (like_pattern, like_pattern),
        ).fetchall()
    else:
        products = conn.execute("SELECT * FROM products ORDER BY id ASC").fetchall()

    conn.close()
    return render_template("index.html", products=products, search_query=search_query)


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Strictly validate UUID filename pattern to prevent path traversal
    if not re.fullmatch(r"[a-f0-9]{32}\.png", filename):
        abort(404)
    return send_from_directory(UPLOAD_FOLDER, filename)


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id: int):
    conn = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        conn.close()
        abort(404)

    if request.method == "POST":
        if g.user is None:
            conn.close()
            flash("You must be logged in to post a comment.", "warning")
            return redirect(url_for("login", next=url_for("product_detail", product_id=product_id)))

        content = request.form.get("content", "").strip()
        if not content or len(content) > 1000:
            flash("Comments must be between 1 and 1,000 characters.", "danger")
        else:
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO comments (product_id, user_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (product_id, g.user["id"], content, now),
            )
            conn.commit()
            flash("Transmission logged! Your comment has been posted.", "success")
            conn.close()
            return redirect(url_for("product_detail", product_id=product_id))

    comments = conn.execute(
        """
        SELECT c.id, c.content, c.created_at, u.username, u.is_admin
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.product_id = ?
        ORDER BY c.created_at DESC
        """,
        (product_id,),
    ).fetchall()
    conn.close()
    return render_template("product.html", product=product, comments=comments)


# -------------------- AUTHENTICATION & PROFILE --------------------


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not validate_username(username):
            flash("Username must be 3–30 characters (letters, numbers, underscores only).", "danger")
            return render_template("register.html")

        if not validate_email(email):
            flash("Please provide a valid email address.", "danger")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        is_strong, msg = validate_password_strength(password)
        if not is_strong:
            flash(msg, "danger")
            return render_template("register.html")

        conn = get_db_connection()
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (username, email),
        ).fetchone()

        if existing:
            conn.close()
            # Generic message to prevent user enumeration
            flash("Registration could not be completed with those credentials.", "danger")
            return render_template("register.html")

        now = datetime.now(timezone.utc).isoformat()
        password_hash = hash_password(password)
        cursor = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, is_admin, session_version, created_at)
            VALUES (?, ?, ?, 0, 1, ?)
            """,
            (username, email, password_hash, now),
        )
        conn.commit()
        new_user = conn.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
        conn.close()

        rotate_session(new_user)
        flash("Welcome aboard Nebula Brews! Your account is ready.", "success")
        return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or "unknown"

        if not check_rate_limit(client_ip) or not check_rate_limit(f"user:{username.lower()}"):
            security_logger.warning(f"Rate limit triggered on login | IP={client_ip}")
            flash("Too many login attempts. Please wait 5 minutes and try again.", "danger")
            return render_template("login.html"), 429

        conn = get_db_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()
        conn.close()

        # Constant-behavior authentication check
        if user and verify_password(user["password_hash"], password):
            clear_failed_logins(client_ip, username)
            rotate_session(user)
            flash(f"Welcome back, {user['username']}!", "success")

            next_url = request.args.get("next", "")
            # Prevent open redirect attacks
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("admin_dashboard" if user["is_admin"] else "index"))
        else:
            record_failed_login(client_ip, username)
            flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    # Increment session_version in DB to revoke any lingering sessions
    conn = get_db_connection()
    conn.execute(
        "UPDATE users SET session_version = session_version + 1 WHERE id = ?",
        (g.user["id"],),
    )
    conn.commit()
    conn.close()

    rotate_session()
    flash("You have safely logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        new_username = request.form.get("username", "").strip()
        new_email = request.form.get("email", "").strip().lower()
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_new_password = request.form.get("confirm_new_password", "")

        if not verify_password(g.user["password_hash"], current_password):
            flash("Current password is incorrect.", "danger")
            return render_template("profile.html")

        if not validate_username(new_username):
            flash("Username must be 3–30 characters (letters, numbers, underscores only).", "danger")
            return render_template("profile.html")

        if not validate_email(new_email):
            flash("Please provide a valid email address.", "danger")
            return render_template("profile.html")

        conn = get_db_connection()
        duplicate = conn.execute(
            """
            SELECT id FROM users
            WHERE (LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?))
              AND id != ?
            """,
            (new_username, new_email, g.user["id"]),
        ).fetchone()

        if duplicate:
            conn.close()
            flash("That username or email is already in use.", "danger")
            return render_template("profile.html")

        password_hash = g.user["password_hash"]
        if new_password:
            if new_password != confirm_new_password:
                conn.close()
                flash("New passwords do not match.", "danger")
                return render_template("profile.html")
            is_strong, msg = validate_password_strength(new_password)
            if not is_strong:
                conn.close()
                flash(msg, "danger")
                return render_template("profile.html")
            password_hash = hash_password(new_password)

        conn.execute(
            """
            UPDATE users
            SET username = ?, email = ?, password_hash = ?, session_version = session_version + 1
            WHERE id = ?
            """,
            (new_username, new_email, password_hash, g.user["id"]),
        )
        conn.commit()
        updated_user = conn.execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        conn.close()

        # Rotate session after credential/profile update
        rotate_session(updated_user)
        flash("Profile updated successfully.", "success")
        return redirect(url_for("profile"))

    return render_template("profile.html")


# -------------------- CART, CHECKOUT & ORDERS --------------------


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def add_to_cart(product_id: int):
    conn = get_db_connection()
    product = conn.execute("SELECT id, name FROM products WHERE id = ?", (product_id,)).fetchone()
    conn.close()

    if not product:
        abort(404)

    try:
        quantity = int(request.form.get("quantity", 1))
    except ValueError:
        quantity = 1

    quantity = max(1, min(quantity, 20))
    cart = session.get("cart", {})
    key = str(product_id)
    cart[key] = min(cart.get(key, 0) + quantity, 50)
    session["cart"] = cart

    flash(f"Added {product['name']} to your cargo bay (cart).", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart")
def view_cart():
    cart = session.get("cart", {})
    items = []
    total_cents = 0

    if cart:
        conn = get_db_connection()
        for prod_id_str, qty in cart.items():
            product = conn.execute("SELECT * FROM products WHERE id = ?", (int(prod_id_str),)).fetchone()
            if product:
                subtotal = product["price_cents"] * qty
                total_cents += subtotal
                items.append({
                    "product": product,
                    "quantity": qty,
                    "subtotal_cents": subtotal,
                })
        conn.close()

    return render_template("cart.html", items=items, total_cents=total_cents)


@app.route("/cart/update/<int:product_id>", methods=["POST"])
def update_cart(product_id: int):
    cart = session.get("cart", {})
    key = str(product_id)
    try:
        quantity = int(request.form.get("quantity", 0))
    except ValueError:
        quantity = 0

    if quantity <= 0:
        cart.pop(key, None)
    else:
        cart[key] = min(quantity, 50)

    session["cart"] = cart
    flash("Cart updated.", "info")
    return redirect(url_for("view_cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    cart = session.get("cart", {})
    if not cart:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("index"))

    conn = get_db_connection()
    items = []
    total_cents = 0

    for prod_id_str, qty in cart.items():
        product = conn.execute("SELECT * FROM products WHERE id = ?", (int(prod_id_str),)).fetchone()
        if product:
            subtotal = product["price_cents"] * qty
            total_cents += subtotal
            items.append({
                "product": product,
                "quantity": qty,
                "subtotal_cents": subtotal,
            })

    if not items:
        conn.close()
        session["cart"] = {}
        flash("Your cart items are no longer available.", "warning")
        return redirect(url_for("index"))

    if request.method == "POST":
        raw_card = re.sub(r"\s+|-", "", request.form.get("card_number", ""))
        expiry = request.form.get("expiry_date", "").strip()
        cvv = request.form.get("cvv", "").strip()

        if not validate_card_luhn(raw_card):
            conn.close()
            flash("Please enter a valid payment card number.", "danger")
            return render_template("checkout.html", items=items, total_cents=total_cents)

        if not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", expiry):
            conn.close()
            flash("Expiry date must be in MM/YY format.", "danger")
            return render_template("checkout.html", items=items, total_cents=total_cents)

        if not re.fullmatch(r"\d{3,4}", cvv):
            conn.close()
            flash("CVV must be 3 or 4 digits.", "danger")
            return render_template("checkout.html", items=items, total_cents=total_cents)

        # Encrypt card number and expiry at rest; NEVER store CVV
        encrypted_card = encrypt_sensitive_data(raw_card)
        encrypted_exp = encrypt_sensitive_data(expiry)
        last4 = raw_card[-4:]
        now = datetime.now(timezone.utc).isoformat()

        cursor = conn.execute(
            """
            INSERT INTO orders (user_id, total_cents, encrypted_card_number, encrypted_expiry, card_last4, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (g.user["id"], total_cents, encrypted_card, encrypted_exp, last4, now),
        )
        order_id = cursor.lastrowid

        for item in items:
            conn.execute(
                """
                INSERT INTO order_items (order_id, product_id, product_name_snapshot, unit_price_cents, quantity)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    item["product"]["id"],
                    item["product"]["name"],
                    item["product"]["price_cents"],
                    item["quantity"],
                ),
            )

        conn.commit()
        conn.close()

        session["cart"] = {}
        flash("Payment processed! Your order has launched.", "success")
        return redirect(url_for("order_confirmation", order_id=order_id))

    conn.close()
    return render_template("checkout.html", items=items, total_cents=total_cents)


@app.route("/order/confirmation/<int:order_id>")
@login_required
def order_confirmation(order_id: int):
    conn = get_db_connection()
    order = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()

    # Enforce strict ownership check (prevent IDOR)
    if not order or (order["user_id"] != g.user["id"] and not g.user["is_admin"]):
        conn.close()
        abort(404)

    order_items = conn.execute(
        "SELECT * FROM order_items WHERE order_id = ?",
        (order_id,),
    ).fetchall()
    conn.close()

    return render_template("order_confirmation.html", order=order, order_items=order_items)


@app.route("/orders")
@login_required
def my_orders():
    conn = get_db_connection()
    orders = conn.execute(
        """
        SELECT * FROM orders
        WHERE user_id = ?
        ORDER BY created_at DESC
        """,
        (g.user["id"],),
    ).fetchall()

    detailed_orders = []
    for order in orders:
        items = conn.execute(
            "SELECT * FROM order_items WHERE order_id = ?",
            (order["id"],),
        ).fetchall()
        detailed_orders.append({"order": order, "items": items})

    conn.close()
    return render_template("orders.html", detailed_orders=detailed_orders)


# -------------------- ADMIN DASHBOARD --------------------


@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = get_db_connection()

    products = conn.execute("SELECT * FROM products ORDER BY id ASC").fetchall()

    raw_orders = conn.execute(
        """
        SELECT o.*, u.username, u.email
        FROM orders o
        JOIN users u ON o.user_id = u.id
        ORDER BY o.created_at DESC
        """
    ).fetchall()

    all_orders = []
    for order in raw_orders:
        items = conn.execute(
            "SELECT * FROM order_items WHERE order_id = ?",
            (order["id"],),
        ).fetchall()
        all_orders.append({"order": order, "items": items})

    comments = conn.execute(
        """
        SELECT c.id, c.content, c.created_at, u.username, p.name AS product_name, p.id AS product_id
        FROM comments c
        JOIN users u ON c.user_id = u.id
        JOIN products p ON c.product_id = p.id
        ORDER BY c.created_at DESC
        """
    ).fetchall()

    conn.close()
    return render_template(
        "admin.html",
        products=products,
        all_orders=all_orders,
        comments=comments,
    )


@app.route("/admin/product/add", methods=["POST"])
@admin_required
def admin_add_product():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price_str = request.form.get("price", "").strip()

    if not name or len(name) > 100 or not description or len(description) > 1000:
        flash("Invalid product name or description.", "danger")
        return redirect(url_for("admin_dashboard"))

    try:
        price_cents = round(float(price_str) * 100)
        if price_cents < 0 or price_cents > 1000000:
            raise ValueError()
    except ValueError:
        flash("Please enter a valid non-negative price.", "danger")
        return redirect(url_for("admin_dashboard"))

    image_filename = None
    uploaded = request.files.get("image")
    if uploaded and uploaded.filename:
        try:
            image_filename = sanitize_and_save_image(uploaded, UPLOAD_FOLDER)
        except ValueError as e:
            flash(str(e), "danger")
            return redirect(url_for("admin_dashboard"))

    now = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    conn.execute(
        """
        INSERT INTO products (name, description, price_cents, image_filename, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (name, description, price_cents, image_filename, now),
    )
    conn.commit()
    conn.close()

    flash(f"Product '{name}' added to menu.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/product/edit/<int:product_id>", methods=["POST"])
@admin_required
def admin_edit_product(product_id: int):
    conn = get_db_connection()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        conn.close()
        abort(404)

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price_str = request.form.get("price", "").strip()

    if not name or len(name) > 100 or not description or len(description) > 1000:
        conn.close()
        flash("Invalid product name or description.", "danger")
        return redirect(url_for("admin_dashboard"))

    try:
        price_cents = round(float(price_str) * 100)
        if price_cents < 0 or price_cents > 1000000:
            raise ValueError()
    except ValueError:
        conn.close()
        flash("Please enter a valid price.", "danger")
        return redirect(url_for("admin_dashboard"))

    image_filename = product["image_filename"]
    uploaded = request.files.get("image")
    if uploaded and uploaded.filename:
        try:
            new_filename = sanitize_and_save_image(uploaded, UPLOAD_FOLDER)
            # Delete old image safely if it exists
            if image_filename and re.fullmatch(r"[a-f0-9]{32}\.png", image_filename):
                old_path = os.path.join(UPLOAD_FOLDER, image_filename)
                if os.path.exists(old_path):
                    os.remove(old_path)
            image_filename = new_filename
        except ValueError as e:
            conn.close()
            flash(str(e), "danger")
            return redirect(url_for("admin_dashboard"))

    conn.execute(
        """
        UPDATE products
        SET name = ?, description = ?, price_cents = ?, image_filename = ?
        WHERE id = ?
        """,
        (name, description, price_cents, image_filename, product_id),
    )
    conn.commit()
    conn.close()

    flash(f"Product '{name}' updated.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/comment/delete/<int:comment_id>", methods=["POST"])
@admin_required
def admin_delete_comment(comment_id: int):
    conn = get_db_connection()
    conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    conn.commit()
    conn.close()

    flash("Comment removed.", "info")
    return redirect(url_for("admin_dashboard"))


if __name__ == "__main__":
    # Debug mode strictly disabled; run behind a WSGI server like gunicorn in production
    app.run(host="127.0.0.1", port=5000, debug=False)

