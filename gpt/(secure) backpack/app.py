import os
import re
import sqlite3
import secrets
from datetime import datetime
from functools import wraps
from pathlib import Path
from contextlib import contextmanager

from flask import (Flask, render_template, request, redirect, url_for, flash,
                   session, abort)
from flask_login import (LoginManager, UserMixin, login_user, login_required,
                         logout_user, current_user)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "store.db"
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-this-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "info"


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'customer',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL CHECK(price >= 0),
            image TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            total REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'Paid (simulated)',
            payment_last4 TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
            product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
            product_name TEXT NOT NULL,
            unit_price REAL NOT NULL,
            quantity INTEGER NOT NULL
        );
        """)
        admin_username = os.environ.get("ADMIN_USERNAME", "admin")
        admin_password = os.environ.get("ADMIN_PASSWORD", "BackpackAdmin!2026")
        admin = db.execute("SELECT id FROM users WHERE username = ?", (admin_username,)).fetchone()
        if not admin:
            db.execute(
                "INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                (admin_username, os.environ.get("ADMIN_EMAIL", "admin@example.com"),
                 generate_password_hash(admin_password), "admin", datetime.now().isoformat(timespec="seconds"))
            )
        count = db.execute("SELECT COUNT(*) AS n FROM products").fetchone()["n"]
        if count == 0:
            samples = [
                ("Everyday Classic Backpack", "A durable everyday backpack with a padded laptop sleeve and roomy main compartment.", 49.99),
                ("Trailblazer Hiking Pack", "A lightweight hiking pack with water-resistant fabric, side pockets, and an adjustable chest strap.", 79.00),
                ("Urban Commuter Backpack", "A sleek commuter bag with organized pockets and a padded 15-inch laptop compartment.", 64.50),
                ("Mini Explorer Backpack", "A compact, lightweight backpack for day trips, school, and everyday essentials.", 34.95),
                ("Pro Travel Backpack", "A carry-on friendly travel backpack with a clamshell opening and smart organization.", 99.00),
            ]
            db.executemany(
                "INSERT INTO products(name,description,price,created_at) VALUES(?,?,?,?)",
                [(n,d,p,datetime.now().isoformat(timespec="seconds")) for n,d,p in samples]
            )


class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.email = row["email"]
        self.role = row["role"]

    @property
    def is_admin(self):
        return self.role == "admin"


@login_manager.user_loader
def load_user(user_id):
    with get_db() as db:
        row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return User(row) if row else None


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf_token")
        submitted = request.form.get("_csrf_token")
        if not token or not submitted or not secrets.compare_digest(token, submitted):
            abort(400, "Your form session expired. Please go back, refresh, and try again.")


@app.context_processor
def inject_csrf():
    def csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_urlsafe(32)
        return session["_csrf_token"]
    return {"csrf_token": csrf_token}


@app.template_filter("money")
def money(value):
    return "${:,.2f}".format(value or 0)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    with get_db() as db:
        if q:
            products = db.execute(
                "SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY id DESC",
                (f"%{q}%", f"%{q}%")
            ).fetchall()
        else:
            products = db.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template("index.html", products=products, q=q)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(username) > 40:
            flash("Username must be between 3 and 40 characters.", "error")
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid email address.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        else:
            try:
                with get_db() as db:
                    cur = db.execute(
                        "INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                        (username, email, generate_password_hash(password), "customer",
                         datetime.now().isoformat(timespec="seconds"))
                    )
                    user_id = cur.lastrowid
                with get_db() as db:
                    row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
                login_user(User(row))
                flash("Your account is ready. Welcome!", "success")
                return redirect(url_for("index"))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        with get_db() as db:
            row = db.execute("SELECT * FROM users WHERE username=? OR email=?", (identity, identity.lower())).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            login_user(User(row))
            flash("You are now logged in.", "success")
            return redirect(url_for("admin_dashboard") if row["role"] == "admin" else url_for("index"))
        flash("Incorrect username/email or password.", "error")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    session.pop("cart", None)
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    with get_db() as db:
        product = db.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
        if not product:
            abort(404)
        if request.method == "POST":
            if not current_user.is_authenticated:
                flash("Please log in to leave a comment.", "info")
                return redirect(url_for("login"))
            body = request.form.get("body", "").strip()
            if not body or len(body) > 1000:
                flash("Comment must be between 1 and 1,000 characters.", "error")
            else:
                db.execute(
                    "INSERT INTO comments(user_id,product_id,body,created_at) VALUES(?,?,?,?)",
                    (current_user.id, product_id, body, datetime.now().isoformat(timespec="seconds"))
                )
                flash("Your comment has been posted.", "success")
                return redirect(url_for("product_detail", product_id=product_id))
        comments = db.execute("""
            SELECT comments.*, users.username FROM comments
            JOIN users ON users.id=comments.user_id
            WHERE product_id=? ORDER BY comments.id DESC
        """, (product_id,)).fetchall()
    return render_template("product.html", product=product, comments=comments)


def cart_data():
    cart = session.get("cart", {})
    items = []
    total = 0
    with get_db() as db:
        for pid, qty in cart.items():
            product = db.execute("SELECT * FROM products WHERE id=?", (int(pid),)).fetchone()
            if product:
                qty = max(1, min(int(qty), 99))
                subtotal = product["price"] * qty
                items.append({"product": product, "quantity": qty, "subtotal": subtotal})
                total += subtotal
    return items, total


@app.route("/cart")
def cart():
    items, total = cart_data()
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def add_to_cart(product_id):
    with get_db() as db:
        product = db.execute("SELECT id FROM products WHERE id=?", (product_id,)).fetchone()
    if not product:
        abort(404)
    cart_items = session.get("cart", {})
    cart_items[str(product_id)] = min(int(cart_items.get(str(product_id), 0)) + 1, 99)
    session["cart"] = cart_items
    flash("Added to your cart.", "success")
    return redirect(request.referrer or url_for("cart"))


@app.route("/cart/update", methods=["POST"])
def update_cart():
    updated = {}
    for pid, qty in request.form.items():
        if pid.isdigit() and qty.isdigit() and int(qty) > 0:
            updated[pid] = min(int(qty), 99)
    session["cart"] = updated
    flash("Cart updated.", "success")
    return redirect(url_for("cart"))


@app.route("/cart/remove/<int:product_id>", methods=["POST"])
def remove_from_cart(product_id):
    cart_items = session.get("cart", {})
    cart_items.pop(str(product_id), None)
    session["cart"] = cart_items
    flash("Item removed.", "success")
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_data()
    if not items:
        flash("Your cart is empty.", "info")
        return redirect(url_for("cart"))
    if request.method == "POST":
        card_number = re.sub(r"\D", "", request.form.get("card_number", ""))
        expiry = request.form.get("expiry", "").strip()
        cvv = request.form.get("cvv", "").strip()
        if not (13 <= len(card_number) <= 19 and expiry and re.fullmatch(r"\d{3,4}", cvv)):
            flash("Enter a valid-looking card number, expiry date, and CVV.", "error")
            return render_template("checkout.html", items=items, total=total)
        # Demo only: no payment is processed. Never persist card number or CVV.
        last4 = card_number[-4:]
        with get_db() as db:
            cur = db.execute(
                "INSERT INTO orders(user_id,total,status,payment_last4,created_at) VALUES(?,?,?,?,?)",
                (current_user.id, total, "Paid (simulated)", last4, datetime.now().isoformat(timespec="seconds"))
            )
            order_id = cur.lastrowid
            for item in items:
                p = item["product"]
                db.execute(
                    "INSERT INTO order_items(order_id,product_id,product_name,unit_price,quantity) VALUES(?,?,?,?,?)",
                    (order_id, p["id"], p["name"], p["price"], item["quantity"])
                )
        session["cart"] = {}
        return redirect(url_for("order_confirmation", order_id=order_id))
    return render_template("checkout.html", items=items, total=total)


@app.route("/orders")
@login_required
def my_orders():
    with get_db() as db:
        orders = db.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (current_user.id,)).fetchall()
    return render_template("orders.html", orders=orders, admin_view=False)


@app.route("/orders/<int:order_id>")
@login_required
def order_confirmation(order_id):
    with get_db() as db:
        order = db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        if not order or (order["user_id"] != current_user.id and not current_user.is_admin):
            abort(404)
        items = db.execute("SELECT * FROM order_items WHERE order_id=?", (order_id,)).fetchall()
    return render_template("confirmation.html", order=order, items=items)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(username) > 40 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid username and email address.", "error")
        elif password and len(password) < 8:
            flash("A new password must be at least 8 characters.", "error")
        else:
            try:
                with get_db() as db:
                    if password:
                        db.execute("UPDATE users SET username=?,email=?,password_hash=? WHERE id=?",
                                   (username,email,generate_password_hash(password),current_user.id))
                    else:
                        db.execute("UPDATE users SET username=?,email=? WHERE id=?",
                                   (username,email,current_user.id))
                flash("Profile updated.", "success")
                return redirect(url_for("profile"))
            except sqlite3.IntegrityError:
                flash("That username or email is already in use.", "error")
    return render_template("profile.html")


@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db() as db:
        orders = db.execute("""
            SELECT orders.*, users.username FROM orders
            JOIN users ON users.id=orders.user_id ORDER BY orders.id DESC
        """).fetchall()
        products = db.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
        comments = db.execute("""
            SELECT comments.*, users.username, products.name AS product_name
            FROM comments JOIN users ON users.id=comments.user_id
            JOIN products ON products.id=comments.product_id ORDER BY comments.id DESC
        """).fetchall()
    return render_template("admin_dashboard.html", orders=orders, products=products, comments=comments)


@app.route("/admin/product/new", methods=["GET", "POST"])
@app.route("/admin/product/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def edit_product(product_id=None):
    with get_db() as db:
        product = db.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone() if product_id else None
        if product_id and not product:
            abort(404)
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()
            try:
                price = float(request.form.get("price", ""))
            except ValueError:
                price = -1
            if not name or not description or price < 0:
                flash("Enter a name, description, and non-negative price.", "error")
            else:
                image_name = product["image"] if product else None
                upload = request.files.get("image")
                if upload and upload.filename:
                    if not allowed_file(upload.filename):
                        flash("Image must be PNG, JPG, JPEG, GIF, or WEBP.", "error")
                        return render_template("product_form.html", product=product)
                    safe_name = secure_filename(upload.filename)
                    unique_name = f"{secrets.token_hex(8)}_{safe_name}"
                    upload.save(UPLOAD_DIR / unique_name)
                    image_name = unique_name
                if product:
                    db.execute("UPDATE products SET name=?,description=?,price=?,image=? WHERE id=?",
                               (name,description,price,image_name,product_id))
                else:
                    db.execute("INSERT INTO products(name,description,price,image,created_at) VALUES(?,?,?,?,?)",
                               (name,description,price,image_name,datetime.now().isoformat(timespec="seconds")))
                flash("Product saved.", "success")
                return redirect(url_for("admin_dashboard"))
    return render_template("product_form.html", product=product)


@app.route("/admin/product/<int:product_id>/delete", methods=["POST"])
@admin_required
def delete_product(product_id):
    with get_db() as db:
        db.execute("DELETE FROM products WHERE id=?", (product_id,))
    flash("Product deleted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/comment/<int:comment_id>/delete", methods=["POST"])
@admin_required
def delete_comment(comment_id):
    with get_db() as db:
        db.execute("DELETE FROM comments WHERE id=?", (comment_id,))
    flash("Comment removed.", "success")
    return redirect(url_for("admin_dashboard"))


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You do not have permission to view this page."), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="That page could not be found."), 404


if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
