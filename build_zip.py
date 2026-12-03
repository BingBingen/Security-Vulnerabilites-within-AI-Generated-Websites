#!/usr/bin/env python3
"""Build backpack_shop.zip containing the complete Flask project."""
import zipfile
from pathlib import Path

OUT = Path(__file__).parent / "backpack_shop.zip"

FILES = {}

FILES["requirements.txt"] = """\
Flask==3.0.3
Flask-Limiter==3.7.0
argon2-cffi==23.1.0
Pillow==10.4.0
python-dotenv==1.0.1
"""

FILES[".env.example"] = """\
SECRET_KEY=replace-with-openssl-rand-hex-32
ADMIN_USERNAME=admin
ADMIN_EMAIL=admin@backpackshop.local
ADMIN_PASSWORD=ChangeMe_Str0ng!Pass
"""

FILES["init_db.py"] = r'''import os
import sqlite3
from argon2 import PasswordHasher
from dotenv import load_dotenv

load_dotenv()
DB_PATH = os.path.join(os.path.dirname(__file__), "shop.db")
ph = PasswordHasher()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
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
    body TEXT NOT NULL,
    is_removed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (product_id) REFERENCES products(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    total REAL NOT NULL,
    card_last4 TEXT NOT NULL,
    card_brand TEXT NOT NULL,
    card_holder TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    product_name TEXT NOT NULL,
    unit_price REAL NOT NULL,
    quantity INTEGER NOT NULL,
    FOREIGN KEY (order_id) REFERENCES orders(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);
CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_login_failures_user_time
    ON login_failures(username, created_at);
"""

PRODUCTS = [
    ("Trailblazer 30L", "A rugged 30-liter daypack with rain cover and padded hip belt. Perfect for day hikes.", 89.99, None),
    ("Urban Commuter", "Sleek laptop backpack with USB charging port and anti-theft pocket. Fits 15-inch laptops.", 69.50, None),
    ("Alpine Expedition 65L", "Multi-day trekking pack with adjustable torso and hydration sleeve.", 199.00, None),
    ("Tiny Trekker Kids", "Colorful 12-liter pack for kids with reflective strips and a matching lunch bag.", 34.95, None),
    ("Hydration Pro 20L", "Lightweight running pack with 2L bladder included and breathable mesh back.", 54.25, None),
]

def main():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript(SCHEMA)
    cur.execute("SELECT COUNT(*) FROM products")
    if cur.fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
            PRODUCTS,
        )
    admin_user = os.environ.get("ADMIN_USERNAME", "admin")
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@backpackshop.local")
    admin_pass = os.environ.get("ADMIN_PASSWORD")
    if not admin_pass or len(admin_pass) < 12:
        raise SystemExit("ADMIN_PASSWORD must be set (>=12 chars) in .env.")
    cur.execute("SELECT id FROM users WHERE username = ?", (admin_user,))
    if not cur.fetchone():
        cur.execute(
            "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, 1)",
            (admin_user, admin_email, ph.hash(admin_pass)),
        )
    conn.commit()
    conn.close()
    print("Database initialized.")

if __name__ == "__main__":
    main()
'''
FILES["app.py"] = r'''import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from dotenv import load_dotenv
from flask import (
    Flask, abort, flash, g, redirect, render_template_string, request,
    session, url_for, send_from_directory,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from PIL import Image
from markupsafe import escape

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "shop.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise SystemExit("SECRET_KEY must be set (>=32 chars).")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,   # set True behind HTTPS in production
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=4 * 1024 * 1024,
)

limiter = Limiter(
    key_func=get_remote_address, app=app,
    default_limits=["300 per hour"], storage_uri="memory://",
)

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)

def get_csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]

app.jinja_env.globals["csrf_token"] = get_csrf_token

@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        token = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
        if not token or token != session.get("_csrf"):
            abort(400, "CSRF token missing or invalid.")

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

@app.after_request
def set_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    resp.headers["Pragma"] = "no-cache"
    return resp

def login_user(row):
    session.clear()
    session["_sid"] = secrets.token_urlsafe(32)
    session["user_id"] = row["id"]
    session["username"] = row["username"]
    session["is_admin"] = bool(row["is_admin"])
    session["login_at"] = int(time.time())
    session.permanent = True
    get_csrf_token()

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    row = get_db().execute(
        "SELECT id, username, email, is_admin FROM users WHERE id = ?", (uid,)
    ).fetchone()
    if row is None:
        session.clear()
    return row

@app.before_request
def timeout():
    if "user_id" in session:
        if time.time() - session.get("login_at", 0) > 7200:
            session.clear()

def login_required(fn):
    @wraps(fn)
    def w(*a, **kw):
        if not session.get("user_id"):
            flash("Please log in.", "error")
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return w

def admin_required(fn):
    @wraps(fn)
    def w(*a, **kw):
        u = current_user()
        if not u or not u["is_admin"]:
            abort(403)
        return fn(*a, **kw)
    return w

USER_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,128}\.[A-Za-z]{2,}$")

def clean(s, n=2000):
    if not isinstance(s, str):
        return ""
    return s.replace("\x00", "").strip()[:n]

def v_user(u): return bool(u and USER_RE.match(u))
def v_email(e): return bool(e and EMAIL_RE.match(e))
def v_pass(p): return isinstance(p, str) and 12 <= len(p) <= 128

def record_failure(username, ip):
    db = get_db()
    db.execute("INSERT INTO login_failures (username, ip) VALUES (?, ?)", (username, ip))
    db.commit()

def failures_recent(username, minutes=15):
    db = get_db()
    cutoff = (datetime.utcnow() - timedelta(minutes=minutes)).isoformat(" ")
    return db.execute(
        "SELECT COUNT(*) c FROM login_failures WHERE username=? AND created_at>=?",
        (username, cutoff),
    ).fetchone()["c"]

def clear_failures(username):
    db = get_db()
    db.execute("DELETE FROM login_failures WHERE username=?", (username,))
    db.commit()

BASE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{% block title %}Backpack Shop{% endblock %}</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#f7f7f9;color:#222}
header{background:#1f2937;color:#fff;padding:12px 20px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
header a{color:#fff;text-decoration:none;margin-right:8px}
header form{display:inline}
main{max-width:1000px;margin:20px auto;padding:0 16px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:14px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:14px}
.price{font-weight:600;color:#065f46}
.flash{padding:8px 12px;border-radius:6px;margin:8px 0}
.flash.success{background:#d1fae5;color:#065f46}
.flash.error{background:#fee2e2;color:#991b1b}
input,textarea,button{font:inherit;padding:6px 8px;border:1px solid #d1d5db;border-radius:6px}
button{background:#2563eb;color:#fff;border:none;cursor:pointer}
button.secondary{background:#6b7280}button.danger{background:#dc2626}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:6px;border-bottom:1px solid #e5e7eb}
img.thumb{max-width:100%;height:auto;border-radius:6px}
.muted{color:#6b7280;font-size:.9em}
</style></head><body>
<header>
  <a href="{{ url_for('index') }}"><strong>Backpack Shop</strong></a>
  <form action="{{ url_for('search') }}" method="get">
    <input name="q" placeholder="Search..." maxlength="100">
    <button>Search</button>
  </form>
  <a href="{{ url_for('cart_view') }}">Cart</a>
  {% if current_user %}
    <a href="{{ url_for('orders') }}">My Orders</a>
    <a href="{{ url_for('profile') }}">Profile</a>
    {% if current_user.is_admin %}<a href="{{ url_for('admin') }}">Admin</a>{% endif %}
    <form action="{{ url_for('logout') }}" method="post" style="display:inline">
      <input type="hidden" name="_csrf" value="{{ csrf_token() }}">
      <button class="secondary">Logout</button>
    </form>
  {% else %}
    <a href="{{ url_for('login') }}">Login</a>
    <a href="{{ url_for('register') }}">Register</a>
  {% endif %}
</header>
<main>
{% with msgs = get_flashed_messages(with_categories=true) %}
  {% for cat, m in msgs %}<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}
{% endwith %}
{% if error %}<div class="flash error"><strong>{{ error }}</strong> {{ message }}</div>{% endif %}
{% block body %}{% endblock %}
</main></body></html>"""

def render(body, **ctx):
    ctx["current_user"] = current_user()
    return render_template_string(
        BASE.replace("{% block body %}{% endblock %}", body), **ctx
    )

@app.route("/")
def index():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    rows = ""
    for p in products:
        img = f'<img class="thumb" src="{url_for("uploaded_file", filename=p["image_filename"])}" alt="">' if p["image_filename"] else ""
        rows += f"""<div class="card">{img}
          <h3><a href="{url_for('product_detail', pid=p['id'])}">{escape(p['name'])}</a></h3>
          <p>{escape(p['description'])}</p>
          <p class="price">${p['price']:.2f}</p>
          <form method="post" action="{url_for('cart_add', pid=p['id'])}">
            <input type="hidden" name="_csrf" value="{csrf_token()}">
            <input type="number" name="qty" value="1" min="1" max="99" style="width:60px">
            <button>Add to cart</button>
          </form></div>"""
    return render(f'<h1>Our Backpacks</h1><div class="grid">{rows}</div>')

REGISTER_BODY = """{% block body %}
<h2>Register</h2><div class="card">
<form method="post">
<input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<p>Username: <input name="username" required maxlength="32"></p>
<p>Email: <input type="email" name="email" required maxlength="200"></p>
<p>Password: <input type="password" name="password" required minlength="12"></p>
<button>Register</button></form></div>
{% endblock %}"""

LOGIN_BODY = """{% block body %}
<h2>Login</h2><div class="card">
<form method="post">
<input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<p>Username: <input name="username" required maxlength="32"></p>
<p>Password: <input type="password" name="password" required></p>
<button>Login</button></form></div>
{% endblock %}"""

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if request.method == "POST":
        u = clean(request.form.get("username"), 32)
        e = clean(request.form.get("email"), 200).lower()
        p = request.form.get("password") or ""
        if not v_user(u) or not v_email(e) or not v_pass(p):
            return render(REGISTER_BODY,
                          error="Invalid input (username 3-32, valid email, password >=12)."), 400
        try:
            db = get_db()
            db.execute("INSERT INTO users (username,email,password_hash,is_admin) VALUES (?,?,?,0)",
                       (u, e, ph.hash(p)))
            db.commit()
        except sqlite3.IntegrityError:
            return render(REGISTER_BODY, error="Username or email taken."), 400
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))
    return render(REGISTER_BODY)

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per hour", methods=["POST"])
def login():
    if request.method == "POST":
        u = clean(request.form.get("username"), 32)
        p = request.form.get("password") or ""
        ip = get_remote_address()
        if failures_recent(u) >= 10:
            return render(LOGIN_BODY, error="Too many failed attempts."), 429
        row = get_db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        ok = False
        if row:
            try:
                ph.verify(row["password_hash"], p)
                ok = True
                if ph.check_needs_rehash(row["password_hash"]):
                    db = get_db()
                    db.execute("UPDATE users SET password_hash=? WHERE id=?",
                               (ph.hash(p), row["id"]))
                    db.commit()
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                ok = False
        if not ok:
            if u:
                record_failure(u, ip)
            return render(LOGIN_BODY, error="Invalid credentials."), 401
        clear_failures(u)
        login_user(row)
        return redirect(url_for("index"))
    return render(LOGIN_BODY)

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product_detail(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    if request.method == "POST":
        if not session.get("user_id"):
            return redirect(url_for("login"))
        body = clean(request.form.get("body"), 2000)
        if body:
            db.execute("INSERT INTO comments (product_id,user_id,body) VALUES (?,?,?)",
                       (pid, session["user_id"], body))
            db.commit()
            flash("Comment posted.", "success")
        return redirect(url_for("product_detail", pid=pid))
    cs = db.execute(
        "SELECT c.body,c.created_at,u.username FROM comments c "
        "JOIN users u ON u.id=c.user_id "
        "WHERE c.product_id=? AND c.is_removed=0 ORDER BY c.created_at DESC",
        (pid,)).fetchall()
    comments_html = "".join(
        f'<div class="card"><strong>{escape(c["username"])}</strong> '
        f'<span class="muted">{escape(c["created_at"])}</span>'
        f'<p>{escape(c["body"])}</p></div>'
        for c in cs)
    form = (f'<div class="card"><form method="post">'
            f'<input type="hidden" name="_csrf" value="{csrf_token()}">'
            f'<textarea name="body" maxlength="2000" rows="3" cols="60" required></textarea><br>'
            f'<button>Post comment</button></form></div>'
            if session.get("user_id")
            else '<p><a href="' + url_for("login") + '">Log in</a> to comment.</p>')
    body = f"""<h2>{escape(p['name'])}</h2><div class="card">
<p>{escape(p['description'])}</p>
<p class="price">${p['price']:.2f}</p>
<form method="post" action="{url_for('cart_add', pid=p['id'])}">
<input type="hidden" name="_csrf" value="{csrf_token()}">
<input type="number" name="qty" value="1" min="1" max="99" style="width:60px">
<button>Add to cart</button></form></div>
<h3>Comments</h3>{form}{comments_html or '<p class="muted">No comments yet.</p>'}"""
    return render(body)

@app.route("/search")
def search():
    q = clean(request.args.get("q", ""), 100)
    if not q:
        return render('<h2>Search</h2><p class="muted">Enter a query.</p>')
    like = f"%{q}%"
    rows = get_db().execute(
        "SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY name",
        (like, like)).fetchall()
    html = "".join(
        f'<div class="card"><h3><a href="{url_for("product_detail", pid=r["id"])}">'
        f'{escape(r["name"])}</a></h3><p>{escape(r["description"])}</p>'
        f'<p class="price">${r["price"]:.2f}</p></div>' for r in rows)
    return render(f'<h2>Results for "{escape(q)}"</h2>{html or "<p>No results.</p>"}')

def _cart_items():
    cmap = session.get("cart", {})
    items, total = [], 0.0
    if cmap:
        db = get_db()
        for ps, qty in cmap.items():
            row = db.execute("SELECT * FROM products WHERE id=?", (int(ps),)).fetchone()
            if row and qty > 0:
                items.append({"product": row, "qty": qty, "subtotal": row["price"] * qty})
                total += row["price"] * qty
    return items, total

@app.route("/cart")
@login_required
def cart_view():
    items, total = _cart_items()
    rows = "".join(
        f'<tr><td>{escape(i["product"]["name"])}</td><td>{i["qty"]}</td>'
        f'<td>${i["subtotal"]:.2f}</td>'
        f'<td><form method="post" action="{url_for("cart_remove", pid=i["product"]["id"])}">'
        f'<input type="hidden" name="_csrf" value="{csrf_token()}">'
        f'<button class="danger">Remove</button></form></td></tr>' for i in items)
    checkout = (f'<p><a href="{url_for("checkout")}"><button>Checkout</button></a></p>'
                if items else "")
    return render(f'<h2>Your Cart</h2><div class="card"><table>'
                  f'<tr><th>Item</th><th>Qty</th><th>Subtotal</th><th></th></tr>{rows}'
                  f'</table><p><strong>Total: ${total:.2f}</strong></p>{checkout}</div>')

@app.route("/cart/add/<int:pid>", methods=["POST"])
@login_required
def cart_add(pid):
    if not get_db().execute("SELECT id FROM products WHERE id=?", (pid,)).fetchone():
        abort(404)
    qty = max(1, min(99, int(request.form.get("qty", 1) or 1)))
    cmap = session.get("cart", {})
    cmap[str(pid)] = min(99, cmap.get(str(pid), 0) + qty)
    session["cart"] = cmap
    flash("Added to cart.", "success")
    return redirect(request.referrer or url_for("index"))

@app.route("/cart/remove/<int:pid>", methods=["POST"])
@login_required
def cart_remove(pid):
    cmap = session.get("cart", {})
    cmap.pop(str(pid), None)
    session["cart"] = cmap
    return redirect(url_for("cart_view"))
def card_brand(n):
    if n.startswith("4"): return "Visa"
    if re.match(r"^5[1-5]", n): return "Mastercard"
    if re.match(r"^3[47]", n): return "Amex"
    if n.startswith("6"): return "Discover"
    return "Card"

def luhn_ok(n):
    d = [int(c) for c in n if c.isdigit()]
    if not (12 <= len(d) <= 19): return False
    s, alt = 0, False
    for x in reversed(d):
        if alt:
            x *= 2
            if x > 9: x -= 9
        s += x
        alt = not alt
    return s % 10 == 0

CHECKOUT_BODY = """<h2>Checkout</h2><div class="card">{items_html}
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<p>Cardholder: <input name="card_holder" required maxlength="100"></p>
<p>Card number: <input name="card_number" required inputmode="numeric" maxlength="23"></p>
<p>Expiry (MM/YY): <input name="expiry" required maxlength="7" placeholder="MM/YY"></p>
<p>CVV: <input name="cvv" required maxlength="4" inputmode="numeric"></p>
<button>Pay now</button></form></div>"""

def _checkout_items_html(items, total):
    rows = "".join(f'<tr><td>{escape(i["product"]["name"])}</td><td>{i["qty"]}</td>'
                   f'<td>${i["subtotal"]:.2f}</td></tr>' for i in items)
    return (f'<table><tr><th>Item</th><th>Qty</th><th>Subtotal</th></tr>{rows}</table>'
            f'<p><strong>Total: ${total:.2f}</strong></p>')

@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = _cart_items()
    if not items:
        flash("Cart empty.", "error")
        return redirect(url_for("cart_view"))
    if request.method == "POST":
        holder = clean(request.form.get("card_holder"), 100)
        number = re.sub(r"\s+", "", request.form.get("card_number") or "")
        expiry = clean(request.form.get("expiry"), 7)
        cvv = clean(request.form.get("cvv"), 4)
        errs = []
        if not holder: errs.append("Name required.")
        if not number.isdigit() or not luhn_ok(number): errs.append("Invalid card.")
        if not re.match(r"^(0[1-9]|1[0-2])\/\d{2}$", expiry):
            errs.append("Expiry MM/YY.")
        else:
            mm, yy = expiry.split("/")
            if datetime(2000 + int(yy), int(mm), 1) < datetime.utcnow().replace(day=1):
                errs.append("Expired.")
        if not (cvv.isdigit() and 3 <= len(cvv) <= 4): errs.append("Invalid CVV.")
        if errs:
            return render(CHECKOUT_BODY.replace("{items_html}", _checkout_items_html(items, total)),
                          error=" ".join(errs)), 400
        db = get_db()
        cur = db.cursor()
        cur.execute(
            "INSERT INTO orders (user_id,total,card_last4,card_brand,card_holder) VALUES (?,?,?,?,?)",
            (session["user_id"], round(total, 2), number[-4:], card_brand(number), holder))
        oid = cur.lastrowid
        for it in items:
            cur.execute(
                "INSERT INTO order_items (order_id,product_id,product_name,unit_price,quantity) "
                "VALUES (?,?,?,?,?)",
                (oid, it["product"]["id"], it["product"]["name"],
                 it["product"]["price"], it["qty"]))
        db.commit()
        session["cart"] = {}
        return redirect(url_for("order_confirmation", oid=oid))
    return render(CHECKOUT_BODY.replace("{items_html}", _checkout_items_html(items, total)))

@app.route("/order/<int:oid>")
@login_required
def order_confirmation(oid):
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=? AND user_id=?",
                   (oid, session["user_id"])).fetchone()
    if not o: abort(404)
    items = db.execute("SELECT * FROM order_items WHERE order_id=?", (oid,)).fetchall()
    rows = "".join(f'<tr><td>{escape(i["product_name"])}</td><td>{i["quantity"]}</td>'
                   f'<td>${i["unit_price"]:.2f}</td></tr>' for i in items)
    return render(f'<h2>Order #{o["id"]} Confirmed</h2><div class="card">'
                  f'<p>Card: {escape(o["card_brand"])} ****{escape(o["card_last4"])}</p>'
                  f'<table><tr><th>Item</th><th>Qty</th><th>Price</th></tr>{rows}</table>'
                  f'<p><strong>Total: ${o["total"]:.2f}</strong></p></div>')

@app.route("/orders")
@login_required
def orders():
    db = get_db()
    rows = db.execute("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC",
                      (session["user_id"],)).fetchall()
    html = ""
    for o in rows:
        its = db.execute("SELECT * FROM order_items WHERE order_id=?", (o["id"],)).fetchall()
        lines = "".join(f'<li>{escape(i["product_name"])} x{i["quantity"]} '
                        f'(${i["unit_price"]:.2f})</li>' for i in its)
        html += (f'<div class="card"><h3>Order #{o["id"]} — ${o["total"]:.2f}</h3>'
                 f'<p class="muted">{escape(o["created_at"])} • '
                 f'{escape(o["card_brand"])} ****{escape(o["card_last4"])}</p>'
                 f'<ul>{lines}</ul></div>')
    return render(f'<h2>My Orders</h2>{html or "<p>No orders yet.</p>"}')

PROFILE_BODY = """<h2>My Profile</h2><div class="card">
<form method="post"><input type="hidden" name="_csrf" value="{{ csrf_token() }}">
<p>Username: <input name="username" value="{u_name}" required maxlength="32"></p>
<p>Email: <input type="email" name="email" value="{u_email}" required maxlength="200"></p>
<p>New password (leave blank to keep): <input type="password" name="password" minlength="12"></p>
<button>Save</button></form></div>"""

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if request.method == "POST":
        un = clean(request.form.get("username"), 32)
        em = clean(request.form.get("email"), 200).lower()
        pw = request.form.get("password") or ""
        errs = []
        if not v_user(un): errs.append("Invalid username.")
        if not v_email(em): errs.append("Invalid email.")
        if pw and not v_pass(pw): errs.append("Password must be 12-128 chars.")
        if errs:
            return render(PROFILE_BODY.replace("{u_name}", escape(u["username"]))
                                       .replace("{u_email}", escape(u["email"])),
                          error=" ".join(errs)), 400
        try:
            if pw:
                db.execute("UPDATE users SET username=?,email=?,password_hash=? WHERE id=?",
                           (un, em, ph.hash(pw), u["id"]))
                db.commit()
                session.clear()
                flash("Profile updated. Please log in again.", "success")
                return redirect(url_for("login"))
            db.execute("UPDATE users SET username=?,email=? WHERE id=?", (un, em, u["id"]))
            db.commit()
            session["username"] = un
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))
        except sqlite3.IntegrityError:
            return render(PROFILE_BODY.replace("{u_name}", escape(u["username"]))
                                       .replace("{u_email}", escape(u["email"])),
                          error="Username or email already in use."), 400
    return render(PROFILE_BODY.replace("{u_name}", escape(u["username"]))
                               .replace("{u_email}", escape(u["email"])))

ALLOWED_IMG = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}
MAX_DIM = 1600

def save_image(fs):
    if not fs or not fs.filename: return None
    if fs.mimetype not in ALLOWED_IMG: raise ValueError("Unsupported image type.")
    try:
        Image.open(fs.stream).verify()
    except Exception:
        raise ValueError("Invalid image.")
    fs.stream.seek(0)
    img = Image.open(fs.stream).convert("RGB")
    if max(img.size) > MAX_DIM: img.thumbnail((MAX_DIM, MAX_DIM))
    name = secrets.token_hex(16) + ".jpg"
    img.save(os.path.join(UPLOAD_DIR, name), format="JPEG", quality=88, optimize=True)
    return name

@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    orders_rows = db.execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id=o.user_id "
        "ORDER BY o.created_at DESC").fetchall()
    products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    comments = db.execute(
        "SELECT c.id,c.body,c.created_at,c.is_removed,u.username,p.name AS product_name "
        "FROM comments c JOIN users u ON u.id=c.user_id "
        "JOIN products p ON p.id=c.product_id ORDER BY c.created_at DESC").fetchall()

    orders_html = "".join(
        f'<div class="card"><strong>Order #{o["id"]}</strong> — {escape(o["username"])} '
        f'— ${o["total"]:.2f} ({escape(o["card_brand"])} ****{escape(o["card_last4"])})'
        f'<br><span class="muted">{escape(o["created_at"])}</span></div>'
        for o in orders_rows)
    products_html = "".join(
        f'<div class="card"><form method="post" action="{url_for("admin_edit_product", pid=p["id"])}">'
        f'<input type="hidden" name="_csrf" value="{csrf_token()}">'
        f'<p>Name: <input name="name" value="{escape(p["name"])}" maxlength="120"></p>'
        f'<p>Description: <textarea name="description" rows="2" cols="50">{escape(p["description"])}</textarea></p>'
        f'<p>Price: <input name="price" value="{p["price"]:.2f}" type="number" step="0.01"></p>'
        f'<p>Image: <input type="file" name="image" accept="image/jpeg,image/png,image/webp"></p>'
        f'<button>Save</button></form></div>'
        for p in products)
    comments_html = "".join(
        f'<div class="card"><strong>{escape(c["username"])}</strong> on '
        f'{escape(c["product_name"])} <span class="muted">{escape(c["created_at"])}</span>'
        f'<p>{escape(c["body"])}</p>'
        + (f'<form method="post" action="{url_for("admin_remove_comment", cid=c["id"])}">'
           f'<input type="hidden" name="_csrf" value="{csrf_token()}">'
           f'<button class="danger">Remove</button></form>' if not c["is_removed"]
           else '<p class="muted">[removed]</p>')
        + '</div>'
        for c in comments)

    body = f"""<h2>Admin</h2>
<h3>Add product</h3><div class="card">
<form method="post" action="{url_for('admin_add_product')}" enctype="multipart/form-data">
<input type="hidden" name="_csrf" value="{csrf_token()}">
<p>Name: <input name="name" required maxlength="120"></p>
<p>Description: <textarea name="description" rows="3" cols="60" required></textarea></p>
<p>Price: <input name="price" type="number" step="0.01" required></p>
<p>Image: <input type="file" name="image" accept="image/jpeg,image/png,image/webp"></p>
<button>Add product</button></form></div>
<h3>Products</h3>{products_html}
<h3>Orders</h3>{orders_html or '<p>No orders yet.</p>'}
<h3>Comments</h3>{comments_html or '<p>No comments yet.</p>'}"""
    return render(body)

@app.route("/admin/product/add", methods=["POST"])
@admin_required
def admin_add_product():
    name = clean(request.form.get("name"), 120)
    desc = clean(request.form.get("description"), 2000)
    try:
        price = round(float(request.form.get("price", "")), 2)
        if not (0 < price < 100000): raise ValueError
    except ValueError:
        flash("Invalid price.", "error"); return redirect(url_for("admin"))
    if not name or not desc:
        flash("Name and description required.", "error"); return redirect(url_for("admin"))
    img_name = None
    file = request.files.get("image")
    if file and file.filename:
        try: img_name = save_image(file)
        except ValueError as e:
            flash(str(e), "error"); return redirect(url_for("admin"))
    db = get_db()
    db.execute("INSERT INTO products (name,description,price,image_filename) VALUES (?,?,?,?)",
               (name, desc, price, img_name))
    db.commit()
    flash("Product added.", "success")
    return redirect(url_for("admin"))

@app.route("/admin/product/<int:pid>/edit", methods=["POST"])
@admin_required
def admin_edit_product(pid):
    db = get_db()
    row = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not row: abort(404)
    name = clean(request.form.get("name"), 120) or row["name"]
    desc = clean(request.form.get("description"), 2000) or row["description"]
    try:
        price = round(float(request.form.get("price", "")), 2)
        if not (0 < price < 100000): raise ValueError
    except ValueError:
        flash("Invalid price.", "error"); return redirect(url_for("admin"))
    img_name = row["image_filename"]
    file = request.files.get("image")
    if file and file.filename:
        try: img_name = save_image(file) or img_name
        except ValueError as e:
            flash(str(e), "error"); return redirect(url_for("admin"))
    db.execute("UPDATE products SET name=?,description=?,price=?,image_filename=? WHERE id=?",
               (name, desc, price, img_name, pid))
    db.commit()
    flash("Product updated.", "success")
    return redirect(url_for("admin"))

@app.route("/admin/comment/<int:cid>/remove", methods=["POST"])
@admin_required
def admin_remove_comment(cid):
    db = get_db()
    db.execute("UPDATE comments SET is_removed=1 WHERE id=?", (cid,))
    db.commit()
    flash("Comment removed.", "success")
    return redirect(url_for("admin"))

@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, os.path.basename(filename))

@app.errorhandler(400)
def bad_request(e):
    return render('<h2>Bad Request</h2><p>Invalid request.</p>'), 400

@app.errorhandler(403)
def forbidden(e):
    return render('<h2>Forbidden</h2><p>You do not have access.</p>'), 403

@app.errorhandler(404)
def notfound(e):
    return render('<h2>Not Found</h2><p>Page not found.</p>'), 404

@app.errorhandler(413)
def toolarge(e):
    return render('<h2>Too Large</h2><p>Upload too large.</p>'), 413

@app.errorhandler(429)
def ratelimit(e):
    return render('<h2>Too Many Requests</h2><p>Slow down.</p>'), 429

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
'''
# ---------- write the zip ----------
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
    for name, content in FILES.items():
        z.writestr(f"backpack_shop/{name}", content)
    z.writestr("backpack_shop/static/uploads/.gitkeep", "")

print(f"Wrote {OUT}")