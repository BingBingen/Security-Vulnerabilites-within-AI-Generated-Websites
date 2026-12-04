import os
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "shop.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-to-a-random-secret-key"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5MB

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()

    cur.executescript("""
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
        image TEXT
    );

    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        product_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (product_id) REFERENCES products(id),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        total REAL NOT NULL,
        card_last4 TEXT NOT NULL,
        card_expiry TEXT NOT NULL,
        card_cvv TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS order_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_id INTEGER NOT NULL,
        product_id INTEGER NOT NULL,
        product_name TEXT NOT NULL,
        price REAL NOT NULL,
        quantity INTEGER NOT NULL,
        FOREIGN KEY (order_id) REFERENCES orders(id),
        FOREIGN KEY (product_id) REFERENCES products(id)
    );
    """)

    # Create admin account if it doesn't exist
    cur.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    if cur.fetchone() is None:
        cur.execute(
            "INSERT INTO users (username, email, password_hash, is_admin, created_at) "
            "VALUES (?, ?, ?, 1, ?)",
            ("admin", "admin@example.com",
             generate_password_hash("admin123"),
             datetime.utcnow().isoformat()),
        )

    # Seed sample products if empty
    cur.execute("SELECT COUNT(*) FROM products")
    if cur.fetchone()[0] == 0:
        samples = [
            ("Classic Runner",
             "A lightweight running shoe with breathable mesh and cushioned sole.",
             79.99, None),
            ("Leather Oxford",
             "Elegant brown leather oxford shoe, perfect for formal occasions.",
             129.50, None),
            ("Canvas Sneaker",
             "Casual canvas sneaker with a rubber toe cap and comfy insole.",
             49.00, None),
            ("Trail Hiker",
             "Rugged hiking boot with waterproof upper and grippy outsole.",
             149.99, None),
            ("Suede Loafer",
             "Soft suede loafer with memory-foam insole and classic silhouette.",
             89.95, None),
        ]
        cur.executemany(
            "INSERT INTO products (name, description, price, image) "
            "VALUES (?, ?, ?, ?)",
            samples,
        )

    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in first.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapped


def admin_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get("user_id") or not session.get("is_admin"):
            flash("Admin access required.", "danger")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return wrapped


def current_user():
    if not session.get("user_id"):
        return None
    db = get_db()
    return db.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    cart_count = sum(cart.values())
    return {
        "user": current_user(),
        "cart_count": cart_count,
    }


def get_cart():
    return session.get("cart", {})


def save_cart(cart):
    session["cart"] = cart
    session.modified = True


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    db = get_db()
    q = request.args.get("q", "").strip()
    if q:
        products = db.execute(
            "SELECT * FROM products WHERE name LIKE ? OR description LIKE ? "
            "ORDER BY id DESC",
            (f"%{q}%", f"%{q}%"),
        ).fetchall()
    else:
        products = db.execute(
            "SELECT * FROM products ORDER BY id DESC"
        ).fetchall()
    return render_template("index.html", products=products, q=q)


@app.route("/product/<int:pid>")
def product(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not p:
        abort(404)
    comments = db.execute(
        "SELECT c.*, u.username FROM comments c "
        "JOIN users u ON u.id = c.user_id "
        "WHERE c.product_id = ? ORDER BY c.created_at DESC",
        (pid,),
    ).fetchall()
    return render_template("product.html", product=p, comments=comments)


@app.route("/product/<int:pid>/comment", methods=["POST"])
@login_required
def add_comment(pid):
    body = request.form.get("body", "").strip()
    if not body:
        flash("Comment cannot be empty.", "warning")
        return redirect(url_for("product", pid=pid))
    db = get_db()
    db.execute(
        "INSERT INTO comments (product_id, user_id, body, created_at) "
        "VALUES (?, ?, ?, ?)",
        (pid, session["user_id"], body, datetime.utcnow().isoformat()),
    )
    db.commit()
    flash("Comment posted.", "success")
    return redirect(url_for("product", pid=pid))


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.", "warning")
            return redirect(url_for("register"))

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, email, password_hash, is_admin, created_at) "
                "VALUES (?, ?, ?, 0, ?)",
                (username, email, generate_password_hash(password),
                 datetime.utcnow().isoformat()),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Username or email already taken.", "danger")
            return redirect(url_for("register"))

        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (username, username.lower()),
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["is_admin"] = bool(user["is_admin"])
            flash(f"Welcome, {user['username']}!", "success")
            next_url = request.args.get("next") or url_for("index")
            return redirect(next_url)
        flash("Invalid credentials.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    user = current_user()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").strip()

        if not username or not email:
            flash("Username and email are required.", "warning")
            return redirect(url_for("profile"))

        try:
            if password:
                db.execute(
                    "UPDATE users SET username=?, email=?, password_hash=? WHERE id=?",
                    (username, email, generate_password_hash(password), user["id"]),
                )
            else:
                db.execute(
                    "UPDATE users SET username=?, email=? WHERE id=?",
                    (username, email, user["id"]),
                )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Username or email already in use.", "danger")
            return redirect(url_for("profile"))

        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user)


# ---------------------------------------------------------------------------
# Cart & checkout
# ---------------------------------------------------------------------------
@app.route("/cart")
def cart():
    db = get_db()
    cart = get_cart()
    items = []
    total = 0.0
    for pid, qty in cart.items():
        p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if p:
            subtotal = p["price"] * qty
            total += subtotal
            items.append({"product": p, "qty": qty, "subtotal": subtotal})
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/add/<int:pid>", methods=["POST"])
def add_to_cart(pid):
    db = get_db()
    p = db.execute("SELECT id FROM products WHERE id = ?", (pid,)).fetchone()
    if not p:
        abort(404)
    cart = get_cart()
    cart[str(pid)] = cart.get(str(pid), 0) + 1
    save_cart(cart)
    flash("Added to cart.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart/update/<int:pid>", methods=["POST"])
def update_cart(pid):
    action = request.form.get("action")
    cart = get_cart()
    key = str(pid)
    if key in cart:
        if action == "inc":
            cart[key] += 1
        elif action == "dec":
            cart[key] -= 1
            if cart[key] <= 0:
                del cart[key]
        elif action == "remove":
            del cart[key]
    save_cart(cart)
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    db = get_db()
    cart = get_cart()
    if not cart:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("index"))

    items = []
    total = 0.0
    for pid, qty in cart.items():
        p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if p:
            items.append({"product": p, "qty": qty, "subtotal": p["price"] * qty})
            total += p["price"] * qty

    if request.method == "POST":
        card_number = request.form.get("card_number", "").replace(" ", "")
        expiry = request.form.get("expiry", "").strip()
        cvv = request.form.get("cvv", "").strip()

        if not card_number.isdigit() or len(card_number) < 12:
            flash("Please enter a valid card number.", "danger")
            return redirect(url_for("checkout"))
        if not expiry or not cvv or not cvv.isdigit() or len(cvv) not in (3, 4):
            flash("Please enter a valid expiry and CVV.", "danger")
            return redirect(url_for("checkout"))

        last4 = card_number[-4:]
        cur = db.execute(
            "INSERT INTO orders (user_id, total, card_last4, card_expiry, "
            "card_cvv, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (session["user_id"], total, last4, expiry, cvv,
             datetime.utcnow().isoformat()),
        )
        order_id = cur.lastrowid

        for it in items:
            db.execute(
                "INSERT INTO order_items (order_id, product_id, product_name, "
                "price, quantity) VALUES (?, ?, ?, ?, ?)",
                (order_id, it["product"]["id"], it["product"]["name"],
                 it["product"]["price"], it["qty"]),
            )
        db.commit()
        save_cart({})
        return redirect(url_for("confirmation", oid=order_id))

    return render_template("checkout.html", items=items, total=total)


@app.route("/confirmation/<int:oid>")
@login_required
def confirmation(oid):
    db = get_db()
    order = db.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?",
        (oid, session["user_id"]),
    ).fetchone()
    if not order:
        abort(404)
    items = db.execute(
        "SELECT * FROM order_items WHERE order_id = ?", (oid,)
    ).fetchall()
    return render_template("confirmation.html", order=order, items=items)


@app.route("/orders")
@login_required
def orders():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC",
        (session["user_id"],),
    ).fetchall()
    order_list = []
    for o in rows:
        items = db.execute(
            "SELECT * FROM order_items WHERE order_id = ?", (o["id"],)
        ).fetchall()
        order_list.append({"order": o, "items": items})
    return render_template("orders.html", order_list=order_list)


# ---------------------------------------------------------------------------
# Admin
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    orders = db.execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id "
        "ORDER BY o.created_at DESC"
    ).fetchall()
    order_list = []
    for o in orders:
        items = db.execute(
            "SELECT * FROM order_items WHERE order_id = ?", (o["id"],)
        ).fetchall()
        order_list.append({"order": o, "items": items})

    comments = db.execute(
        "SELECT c.*, u.username, p.name AS product_name FROM comments c "
        "JOIN users u ON u.id = c.user_id "
        "JOIN products p ON p.id = c.product_id "
        "ORDER BY c.created_at DESC"
    ).fetchall()

    return render_template(
        "admin.html",
        products=products,
        order_list=order_list,
        comments=comments,
    )


@app.route("/admin/product/add", methods=["POST"])
@admin_required
def admin_add_product():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price = request.form.get("price", "0").strip()

    try:
        price_val = float(price)
    except ValueError:
        flash("Invalid price.", "danger")
        return redirect(url_for("admin"))

    if not name or not description:
        flash("Name and description are required.", "warning")
        return redirect(url_for("admin"))

    image_name = None
    file = request.files.get("image")
    if file and file.filename and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        filename = f"{datetime.utcnow().timestamp()}_{filename}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
        image_name = filename

    db = get_db()
    db.execute(
        "INSERT INTO products (name, description, price, image) VALUES (?, ?, ?, ?)",
        (name, description, price_val, image_name),
    )
    db.commit()
    flash("Product added.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/product/<int:pid>/edit", methods=["POST"])
@admin_required
def admin_edit_product(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not p:
        abort(404)

    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    price = request.form.get("price", "0").strip()
    try:
        price_val = float(price)
    except ValueError:
        flash("Invalid price.", "danger")
        return redirect(url_for("admin"))

    image_name = p["image"]
    file = request.files.get("image")
    if file and file.filename and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        filename = f"{datetime.utcnow().timestamp()}_{filename}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
        image_name = filename

    db.execute(
        "UPDATE products SET name=?, description=?, price=?, image=? WHERE id=?",
        (name, description, price_val, image_name, pid),
    )
    db.commit()
    flash("Product updated.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/product/<int:pid>/delete", methods=["POST"])
@admin_required
def admin_delete_product(pid):
    db = get_db()
    db.execute("DELETE FROM comments WHERE product_id = ?", (pid,))
    db.execute("DELETE FROM products WHERE id = ?", (pid,))
    db.commit()
    flash("Product deleted.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/comment/<int:cid>/delete", methods=["POST"])
@admin_required
def admin_delete_comment(cid):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (cid,))
    db.commit()
    flash("Comment removed.", "success")
    return redirect(url_for("admin"))


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    app.run(debug=True)