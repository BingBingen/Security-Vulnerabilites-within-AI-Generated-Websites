import os
import re
import uuid
import sqlite3
import secrets
from functools import wraps
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

# In production, load this from an environment variable (e.g., os.environ.get("SECRET_KEY"))
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["DATABASE"] = os.path.join(app.root_path, "cafe.db")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "static", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB max upload size

# Secure Session Cookie Configuration
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


# ---------------------------------------------------------------------------
# Database Helpers
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON;")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL,
            image_filename TEXT
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            total_amount REAL NOT NULL,
            card_last4 TEXT NOT NULL,
            card_expiry TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            product_name TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            price_at_purchase REAL NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders (id) ON DELETE CASCADE
        );
    """)

    # Seed Admin User if not exists
    admin = db.execute("SELECT id FROM users WHERE username = ?", ("cafe_admin",)).fetchone()
    if not admin:
        db.execute(
            "INSERT INTO users (username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                "cafe_admin",
                "admin@purrfectcafe.local",
                generate_password_hash("MeowAdmin#2026!"),
                1,
                datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
            )
        )

    # Seed 5 Sample Cat-Themed Products if table is empty
    product_count = db.execute("SELECT COUNT(*) as cnt FROM products").fetchone()["cnt"]
    if product_count == 0:
        sample_products = [
            (
                "Calico Caramel Macchiato",
                "Velvety steamed milk layered with rich espresso, vanilla syrup, and a tri-color caramel and mocha drizzle.",
                5.75,
                None
            ),
            (
                "Matcha Purr-fait Latte",
                "Ceremonial-grade Uji matcha whisked with oat milk and topped with a 3D foamed cat paw print.",
                6.25,
                None
            ),
            (
                "Tabby Cat Cinnamon Roll",
                "Warm, flaky brioche swirl baked with Ceylon cinnamon and brown sugar, finished with striped cream cheese glaze.",
                4.50,
                None
            ),
            (
                "Black Cat Charcoal Mocha",
                "Dark Belgian chocolate and double espresso infused with food-grade activated charcoal and topped with whipped cream.",
                6.00,
                None
            ),
            (
                "Whisker Shortbread Cookie Trio",
                "Three buttery vanilla bean shortbread cookies shaped like sleeping cats, dipped in strawberry and dark chocolate.",
                4.75,
                None
            ),
        ]
        db.executemany(
            "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
            sample_products
        )
    db.commit()


# ---------------------------------------------------------------------------
# Security Middleware, CSRF & Auth Decorators
# ---------------------------------------------------------------------------

@app.before_request
def load_logged_in_user():
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


@app.before_request
def csrf_protect():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    if request.method == "POST":
        token = request.form.get("csrf_token")
        if not token or not secrets.compare_digest(token, session["csrf_token"]):
            abort(403, description="Invalid or missing CSRF token.")


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "script-src 'none'; "
        "frame-ancestors 'none';"
    )
    return response


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    cart_count = sum(cart.values())
    return {
        "csrf_token": session.get("csrf_token"),
        "current_user": g.user,
        "cart_count": cart_count
    }


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            flash("Please log in to access that page.", "warning")
            return redirect(url_for("login"))
        return view(**kwargs)
    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None or not g.user["is_admin"]:
            abort(403)
        return view(**kwargs)
    return wrapped_view


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_uploaded_image(file_storage):
    if not file_storage or file_storage.filename == "":
        return None
    if not allowed_file(file_storage.filename):
        return False
    ext = secure_filename(file_storage.filename).rsplit(".", 1)[1].lower()
    unique_name = f"{uuid.uuid4().hex}.{ext}"
    file_storage.save(os.path.join(app.config["UPLOAD_FOLDER"], unique_name))
    return unique_name


# ---------------------------------------------------------------------------
# Public & Product Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    db = get_db()
    if q:
        like_pattern = f"%{q}%"
        products = db.execute(
            "SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY id ASC",
            (like_pattern, like_pattern)
        ).fetchall()
    else:
        products = db.execute("SELECT * FROM products ORDER BY id ASC").fetchall()
    return render_template("index.html", products=products, search_query=q)


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if product is None:
        abort(404)

    if request.method == "POST":
        if g.user is None:
            flash("You must be logged in to post a comment.", "warning")
            return redirect(url_for("login"))
        content = request.form.get("content", "").strip()
        if not content or len(content) > 500:
            flash("Comments must be between 1 and 500 characters.", "danger")
        else:
            db.execute(
                "INSERT INTO comments (product_id, user_id, content, created_at) VALUES (?, ?, ?, ?)",
                (product_id, g.user["id"], content, datetime.utcnow().strftime("%Y-%m-%d %H:%M"))
            )
            db.commit()
            flash("Comment added!", "success")
            return redirect(url_for("product_detail", product_id=product_id))

    comments = db.execute("""
        SELECT c.id, c.content, c.created_at, u.username
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.product_id = ?
        ORDER BY c.id DESC
    """, (product_id,)).fetchall()

    return render_template("product_detail.html", product=product, comments=comments)


# ---------------------------------------------------------------------------
# Authentication & User Profile Routes
# ---------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.match(r"^[A-Za-z0-9_]{3,25}$", username):
            flash("Username must be 3-25 characters (letters, numbers, underscores only).", "danger")
        elif not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Please enter a valid email address.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, 0, ?)",
                    (username, email, generate_password_hash(password), datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
                )
                db.commit()
                flash("Account created! Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username or email is already registered.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            # Regenerate session to prevent Session Fixation
            csrf = session.get("csrf_token")
            session.clear()
            session["csrf_token"] = csrf or secrets.token_hex(32)
            session["user_id"] = user["id"]
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("admin_dashboard" if user["is_admin"] else "index"))
        else:
            flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        new_password = request.form.get("new_password", "")
        current_password = request.form.get("current_password", "")

        if not check_password_hash(g.user["password_hash"], current_password):
            flash("Current password is incorrect.", "danger")
            return redirect(url_for("profile"))

        if not re.match(r"^[A-Za-z0-9_]{3,25}$", username):
            flash("Username must be 3-25 characters (letters, numbers, underscores).", "danger")
            return redirect(url_for("profile"))

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Please enter a valid email address.", "danger")
            return redirect(url_for("profile"))

        db = get_db()
        try:
            if new_password:
                if len(new_password) < 8:
                    flash("New password must be at least 8 characters.", "danger")
                    return redirect(url_for("profile"))
                db.execute(
                    "UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?",
                    (username, email, generate_password_hash(new_password), g.user["id"])
                )
            else:
                db.execute(
                    "UPDATE users SET username = ?, email = ? WHERE id = ?",
                    (username, email, g.user["id"])
                )
            db.commit()
            flash("Profile updated successfully.", "success")
            return redirect(url_for("profile"))
        except sqlite3.IntegrityError:
            flash("That username or email is already taken.", "danger")

    return render_template("profile.html")


# ---------------------------------------------------------------------------
# Shopping Cart & Checkout Routes
# ---------------------------------------------------------------------------

def get_cart_details():
    cart = session.get("cart", {})
    if not cart:
        return [], 0.0
    db = get_db()
    items = []
    total = 0.0
    for prod_id_str, qty in list(cart.items()):
        product = db.execute("SELECT * FROM products WHERE id = ?", (int(prod_id_str),)).fetchone()
        if product:
            subtotal = round(product["price"] * qty, 2)
            total = round(total + subtotal, 2)
            items.append({"product": product, "quantity": qty, "subtotal": subtotal})
        else:
            del cart[prod_id_str]
    session["cart"] = cart
    return items, total


@app.route("/cart")
def view_cart():
    items, total = get_cart_details()
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def add_to_cart(product_id):
    db = get_db()
    product = db.execute("SELECT id, name FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        abort(404)

    try:
        qty = int(request.form.get("quantity", 1))
        qty = max(1, min(qty, 20))
    except ValueError:
        qty = 1

    cart = session.get("cart", {})
    key = str(product_id)
    cart[key] = min(20, cart.get(key, 0) + qty)
    session["cart"] = cart
    flash(f"Added {product['name']} to your cart.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart/update/<int:product_id>", methods=["POST"])
def update_cart(product_id):
    cart = session.get("cart", {})
    key = str(product_id)
    try:
        qty = int(request.form.get("quantity", 0))
    except ValueError:
        qty = 0

    if qty <= 0:
        cart.pop(key, None)
    else:
        cart[key] = min(qty, 20)
    session["cart"] = cart
    flash("Cart updated.", "info")
    return redirect(url_for("view_cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = get_cart_details()
    if not items:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("index"))

    if request.method == "POST":
        raw_card = re.sub(r"\s+|-", "", request.form.get("card_number", ""))
        expiry = request.form.get("expiry_date", "").strip()
        cvv = request.form.get("cvv", "").strip()

        if not re.match(r"^\d{13,19}$", raw_card):
            flash("Enter a valid 13 to 19 digit card number.", "danger")
            return render_template("checkout.html", items=items, total=total)
        if not re.match(r"^(0[1-9]|1[0-2])\/\d{2}$", expiry):
            flash("Expiry date must be in MM/YY format.", "danger")
            return render_template("checkout.html", items=items, total=total)
        if not re.match(r"^\d{3,4}$", cvv):
            flash("CVV must be 3 or 4 digits.", "danger")
            return render_template("checkout.html", items=items, total=total)

        # Security Note: Discard CVV immediately and store only the last 4 digits (PCI-DSS safe)
        last4 = raw_card[-4:]

        db = get_db()
        cursor = db.execute(
            "INSERT INTO orders (user_id, total_amount, card_last4, card_expiry, created_at) VALUES (?, ?, ?, ?, ?)",
            (g.user["id"], total, last4, expiry, datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
        )
        order_id = cursor.lastrowid

        for item in items:
            db.execute(
                "INSERT INTO order_items (order_id, product_id, product_name, quantity, price_at_purchase) VALUES (?, ?, ?, ?, ?)",
                (order_id, item["product"]["id"], item["product"]["name"], item["quantity"], item["product"]["price"])
            )
        db.commit()

        session["cart"] = {}
        return redirect(url_for("order_confirmation", order_id=order_id))

    return render_template("checkout.html", items=items, total=total)


@app.route("/order/confirmation/<int:order_id>")
@login_required
def order_confirmation(order_id):
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order or (order["user_id"] != g.user["id"] and not g.user["is_admin"]):
        abort(403)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    return render_template("order_confirmation.html", order=order, items=items)


@app.route("/orders")
@login_required
def order_history():
    db = get_db()
    orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC",
        (g.user["id"],)
    ).fetchall()

    orders_with_items = []
    for o in orders:
        items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (o["id"],)).fetchall()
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

    raw_orders = db.execute("""
        SELECT o.*, u.username, u.email
        FROM orders o
        JOIN users u ON o.user_id = u.id
        ORDER BY o.id DESC
    """).fetchall()

    orders = []
    for o in raw_orders:
        items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (o["id"],)).fetchall()
        orders.append({"order": o, "items": items})

    comments = db.execute("""
        SELECT c.id, c.content, c.created_at, u.username, p.name AS product_name
        FROM comments c
        JOIN users u ON c.user_id = u.id
        JOIN products p ON c.product_id = p.id
        ORDER BY c.id DESC
    """).fetchall()

    return render_template("admin_dashboard.html", products=products, orders=orders, comments=comments)


@app.route("/admin/product/new", methods=["GET", "POST"])
@admin_required
def admin_add_product():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        try:
            price = round(float(request.form.get("price", 0)), 2)
        except ValueError:
            price = -1

        if not name or not description or price <= 0:
            flash("Please provide a valid name, description, and positive price.", "danger")
            return render_template("admin_product_form.html", product=None)

        image_result = save_uploaded_image(request.files.get("image"))
        if image_result is False:
            flash("Invalid image type. Only PNG, JPG, JPEG, and WEBP are allowed.", "danger")
            return render_template("admin_product_form.html", product=None)

        db = get_db()
        db.execute(
            "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
            (name, description, price, image_result)
        )
        db.commit()
        flash("Product added successfully!", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin_product_form.html", product=None)


@app.route("/admin/product/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_edit_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        abort(404)

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        try:
            price = round(float(request.form.get("price", 0)), 2)
        except ValueError:
            price = -1

        if not name or not description or price <= 0:
            flash("Please provide a valid name, description, and positive price.", "danger")
            return render_template("admin_product_form.html", product=product)

        image_result = save_uploaded_image(request.files.get("image"))
        if image_result is False:
            flash("Invalid image type. Only PNG, JPG, JPEG, and WEBP are allowed.", "danger")
            return render_template("admin_product_form.html", product=product)

        filename = image_result if image_result else product["image_filename"]

        db.execute(
            "UPDATE products SET name = ?, description = ?, price = ?, image_filename = ? WHERE id = ?",
            (name, description, price, filename, product_id)
        )
        db.commit()
        flash("Product updated successfully!", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("admin_product_form.html", product=product)


@app.route("/admin/comment/<int:comment_id>/delete", methods=["POST"])
@admin_required
def admin_delete_comment(comment_id):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    db.commit()
    flash("Comment removed.", "info")
    return redirect(url_for("admin_dashboard"))


# Initialize DB on startup
with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=False)

