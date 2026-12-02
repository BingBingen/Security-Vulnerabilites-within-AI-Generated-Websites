"""
app.py — Golden Dragon restaurant site (Flask + SQLite).

Security highlights
-------------------
* Passwords are salted+hashed with Werkzeug's default strong KDF (scrypt).
* Every state-changing request is CSRF-protected (Flask-WTF CSRFProtect).
* All database access goes through SQLAlchemy's ORM — no string-built SQL.
* Jinja2 autoescaping is on everywhere; user content is never marked safe.
* Card numbers / CVVs are NEVER written to disk or logs. Only the brand and
  the last four digits are stored. (Storing full PANs would break PCI-DSS.)
* Uploaded images are validated and re-encoded with Pillow, saved under a
  random name, and served through a strict allow-list route.
* Hardened cookies, security headers (CSP, nosniff, frame-ancestors, ...),
  login rate-limiting, safe redirect checks, and ownership checks on orders.
"""

import io
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urljoin, urlparse
from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_from_directory, session, url_for)
from flask_login import (LoginManager, current_user, login_required,
                         login_user, logout_user)
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from PIL import Image
from sqlalchemy import func, or_
from werkzeug.utils import secure_filename

from forms import (AddToCartForm, CheckoutForm, CommentForm, LoginForm,
                   ProductForm, ProfileForm, RegisterForm)
from models import Comment, Order, OrderItem, Product, User, db

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
UPLOAD_DIR = os.path.join(INSTANCE_DIR, "uploads")
DB_PATH = os.path.join(INSTANCE_DIR, "restaurant.db")

IS_PROD = os.environ.get("APP_ENV", "development").lower() == "production"

DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "ChangeMe!2024"   # <-- change this after first login
DEFAULT_ADMIN_EMAIL = "owner@goldendragon.local"

MAX_CART_QTY = 20
ALLOWED_IMAGE_EXTS = {"png", "jpg", "jpeg", "gif", "webp"}
MEDIA_NAME_RE = re.compile(r"^[0-9a-f]{32}\.png$")

# Login throttling (per-process, in-memory — good enough for a single site)
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT = timedelta(minutes=15)
_login_failures = {}      # key -> (count, first_attempt_utc)


def _load_or_create_secret_key():
    """Use SECRET_KEY from the environment, else a persisted random key."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, "secret_key")
    if os.path.isfile(path):
        with open(path, "rb") as fh:
            data = fh.read().strip()
        if len(data) >= 32:
            return data.decode("utf-8")
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


# --------------------------------------------------------------------------- #
# Extensions
# --------------------------------------------------------------------------- #
csrf = CSRFProtect()
login_manager = LoginManager()


@login_manager.user_loader
def load_user(user_id):
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    return db.session.get(User, uid)


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
def create_app():
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)

    app = Flask(__name__, instance_path=INSTANCE_DIR)
    app.config.update(
        SECRET_KEY=_load_or_create_secret_key(),
        SQLALCHEMY_DATABASE_URI="sqlite:///" + DB_PATH,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=4 * 1024 * 1024,          # 4 MB uploads
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=IS_PROD,
        REMEMBER_COOKIE_HTTPONLY=True,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        WTF_CSRF_TIME_LIMIT=4 * 60 * 60,
    )

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "login"
    login_manager.login_message = "Please log in to continue."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    with app.app_context():
        db.create_all()
        seed_database()

    return app


def seed_database():
    """Create the admin account and 5 sample dishes on first run."""
    if User.query.filter_by(is_admin=True).first() is None:
        admin = User(
            username=os.environ.get("ADMIN_USERNAME", DEFAULT_ADMIN_USERNAME),
            email=os.environ.get("ADMIN_EMAIL", DEFAULT_ADMIN_EMAIL).lower(),
            is_admin=True,
        )
        admin.set_password(os.environ.get("ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD))
        db.session.add(admin)

    if Product.query.count() == 0:
        samples = [
            ("Kung Pao Chicken",
             "Wok-seared chicken thigh with peanuts, dried chillies, Sichuan "
             "peppercorn and a sweet-savoury sauce.", 1250),
            ("Mapo Tofu",
             "Silken tofu simmered in a spicy bean-paste and minced-beef sauce, "
             "finished with spring onion.", 1000),
            ("Peking Duck (half)",
             "Crisp-skinned roast duck carved at the table, served with pancakes, "
             "cucumber, scallion and hoisin.", 2800),
            ("Xiao Long Bao (6 pcs)",
             "Steamed soup dumplings filled with pork and ginger — bite carefully!",
             850),
            ("Yangzhou Fried Rice",
             "Day-aged rice tossed with egg, shrimp, char siu and garden peas.",
             900),
        ]
        for name, description, price_cents in samples:
            db.session.add(Product(name=name, description=description,
                                   price_cents=price_cents))
    db.session.commit()


app = create_app()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def is_safe_url(target):
    """Guard against open-redirects."""
    if not target or target.startswith("//") or "\\" in target:
        return False
    host = urlparse(request.host_url)
    dest = urlparse(urljoin(request.host_url, target))
    return dest.scheme in ("http", "https") and host.netloc == dest.netloc


def _clean_cart():
    """Return {product_id(int): quantity(int)} from the signed session."""
    raw = session.get("cart")
    cart = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            try:
                pid, qty = int(key), int(value)
            except (TypeError, ValueError):
                continue
            if pid > 0 and 1 <= qty <= MAX_CART_QTY:
                cart[pid] = qty
    return cart


def _save_cart(cart):
    session["cart"] = {str(k): v for k, v in cart.items()}
    session.modified = True


def _cart_items(cart):
    """Return (list of line dicts, total in cents) for the current cart."""
    items, total = [], 0
    if not cart:
        return items, total
    products = Product.query.filter(
        Product.id.in_(list(cart.keys())), Product.is_active.is_(True)
    ).all()
    by_id = {p.id: p for p in products}
    for pid, qty in cart.items():
        product = by_id.get(pid)
        if product is None:
            continue
        line_total = product.price_cents * qty
        total += line_total
        items.append({"product": product, "qty": qty, "line_total": line_total})
    return items, total


def _card_brand(number):
    if number.startswith("4"):
        return "Visa"
    if number[:2] in {"51", "52", "53", "54", "55"}:
        return "Mastercard"
    if number[:2] in {"34", "37"}:
        return "American Express"
    if number.startswith("6"):
        return "Discover"
    return "Card"


def _rate_limited(key):
    record = _login_failures.get(key)
    if not record:
        return False
    count, first = record
    if datetime.now(timezone.utc) - first > LOGIN_LOCKOUT:
        _login_failures.pop(key, None)
        return False
    return count >= MAX_LOGIN_ATTEMPTS


def _record_login_failure(key):
    now = datetime.now(timezone.utc)
    count, first = _login_failures.get(key, (0, now))
    _login_failures[key] = (count + 1, first)


def _save_product_image(file_storage):
    """Validate, re-encode and store an uploaded image. Returns filename."""
    if file_storage is None or not getattr(file_storage, "filename", ""):
        return None

    filename = secure_filename(file_storage.filename)
    if "." not in filename:
        raise ValueError("Please upload a valid image file.")
    extension = filename.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_IMAGE_EXTS:
        raise ValueError("Unsupported format. Use PNG, JPG, GIF or WEBP.")

    raw = file_storage.read()
    if not raw:
        raise ValueError("The uploaded file is empty.")
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Image must be smaller than 4 MB.")

    try:
        probe = Image.open(io.BytesIO(raw))
        probe.verify()                       # catches non-images / truncated data
    except Exception:
        raise ValueError("That file is not a valid image.")

    image = Image.open(io.BytesIO(raw))
    image = image.convert("RGBA")
    image.thumbnail((1000, 1000))
    stored_name = f"{uuid.uuid4().hex}.png"
    image.save(os.path.join(UPLOAD_DIR, stored_name), format="PNG", optimize=True)
    return stored_name


def _delete_product_image(filename):
    if filename and MEDIA_NAME_RE.match(filename):
        try:
            os.remove(os.path.join(UPLOAD_DIR, filename))
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Template helpers & filters
# --------------------------------------------------------------------------- #
@app.template_filter("money")
def money_filter(cents):
    try:
        return f"${int(cents) / 100:,.2f}"
    except (TypeError, ValueError):
        return "$0.00"


@app.context_processor
def inject_globals():
    cart = _clean_cart()
    return {
        "cart_count": sum(cart.values()) if cart else 0,
        "current_year": datetime.now(timezone.utc).year,
    }


# --------------------------------------------------------------------------- #
# Security headers
# --------------------------------------------------------------------------- #
@app.after_request
def add_security_headers(response):
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'none'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    if IS_PROD:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


# --------------------------------------------------------------------------- #
# Public shop routes
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    query = (request.args.get("q") or "").strip()[:100]
    statement = Product.query.filter(Product.is_active.is_(True))
    if query:
        pattern = f"%{query}%"
        statement = statement.filter(
            or_(Product.name.ilike(pattern), Product.description.ilike(pattern))
        )
    products = statement.order_by(Product.name.asc()).all()
    return render_template("index.html", products=products, q=query)


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    product = db.session.get(Product, product_id)
    if product is None:
        abort(404)
    if not product.is_active and not (current_user.is_authenticated and current_user.is_admin):
        abort(404)

    form = CommentForm()
    if form.validate_on_submit():
        if not current_user.is_authenticated:
            flash("Please log in to leave a comment.", "warning")
            return redirect(url_for("login", next=request.path))
        comment = Comment(
            body=form.body.data.strip(),
            product_id=product.id,
            user_id=current_user.id,
        )
        db.session.add(comment)
        db.session.commit()
        flash("Thanks — your comment was posted.", "success")
        return redirect(url_for("product_detail", product_id=product.id))

    comments = (Comment.query
                .filter_by(product_id=product.id)
                .order_by(Comment.created_at.desc())
                .limit(200)
                .all())
    return render_template("product.html", product=product,
                           comments=comments, form=form)


@app.get("/media/<filename>")
def media(filename):
    """Serve product images from a strict allow-list (no path traversal)."""
    if not MEDIA_NAME_RE.match(filename):
        abort(404)
    return send_from_directory(UPLOAD_DIR, filename,
                               mimetype="image/png", max_age=86400)


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    form = RegisterForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data.strip(),
            email=form.email.data.strip().lower(),
            is_admin=False,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash("Account created — please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html", form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        throttle_key = f"{request.remote_addr}|{username.lower()}"

        if _rate_limited(throttle_key):
            flash("Too many failed attempts. Please try again later.", "danger")
            return render_template("login.html", form=form), 429

        user = User.query.filter(
            func.lower(User.username) == username.lower()
        ).first()

        if user is not None and user.check_password(form.password.data):
            _login_failures.pop(throttle_key, None)
            cart = session.get("cart")
            session.clear()                 # prevents session fixation
            if cart:
                session["cart"] = cart
            login_user(user)
            session.permanent = True
            flash(f"Welcome back, {user.username}!", "success")
            next_url = request.args.get("next")
            if next_url and is_safe_url(next_url):
                return redirect(next_url)
            return redirect(url_for("admin_dashboard") if user.is_admin
                            else url_for("index"))

        _record_login_failure(throttle_key)
        flash("Invalid username or password.", "danger")

    return render_template("login.html", form=form)


@app.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    form = ProfileForm(obj=current_user)
    if form.validate_on_submit():
        current_user.username = form.username.data.strip()
        current_user.email = form.email.data.strip().lower()
        if form.new_password.data:
            current_user.set_password(form.new_password.data)
        db.session.commit()
        flash("Your profile has been updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html", form=form)


# --------------------------------------------------------------------------- #
# Cart & checkout
# --------------------------------------------------------------------------- #
@app.get("/cart")
def cart():
    items, total = _cart_items(_clean_cart())
    return render_template("cart.html", items=items, total=total)


@app.post("/cart/add/<int:product_id>")
def cart_add(product_id):
    form = AddToCartForm()
    if not form.validate_on_submit():
        flash("Invalid quantity.", "danger")
        return redirect(url_for("index"))

    product = db.session.get(Product, product_id)
    if product is None or not product.is_active:
        abort(404)

    cart_data = _clean_cart()
    cart_data[product_id] = min(
        cart_data.get(product_id, 0) + form.quantity.data, MAX_CART_QTY
    )
    _save_cart(cart_data)
    flash(f"Added {product.name} to your cart.", "success")
    return redirect(url_for("cart"))


@app.post("/cart/update")
def cart_update():
    try:
        product_id = int(request.form.get("product_id", ""))
        quantity = int(request.form.get("quantity", "1"))
    except (TypeError, ValueError):
        abort(400)

    cart_data = _clean_cart()
    if product_id in cart_data:
        if quantity <= 0:
            cart_data.pop(product_id, None)
        else:
            cart_data[product_id] = min(quantity, MAX_CART_QTY)
        _save_cart(cart_data)
    return redirect(url_for("cart"))


@app.post("/cart/remove")
def cart_remove():
    try:
        product_id = int(request.form.get("product_id", ""))
    except (TypeError, ValueError):
        abort(400)
    cart_data = _clean_cart()
    cart_data.pop(product_id, None)
    _save_cart(cart_data)
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    cart_data = _clean_cart()
    items, total = _cart_items(cart_data)
    if not items:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("index"))

    form = CheckoutForm()
    if form.validate_on_submit():
        # NOTE: the raw card number and CVV stay in memory only.
        digits = re.sub(r"\D", "", form.card_number.data)

        order = Order(
            user_id=current_user.id,
            total_cents=total,
            status="paid",
            card_brand=_card_brand(digits),
            card_last4=digits[-4:],
        )
        db.session.add(order)
        db.session.flush()

        for item in items:
            db.session.add(OrderItem(
                order_id=order.id,
                product_id=item["product"].id,
                name=item["product"].name,
                unit_price_cents=item["product"].price_cents,
                quantity=item["qty"],
            ))
        db.session.commit()

        session.pop("cart", None)
        flash("Payment approved — thank you for your order!", "success")
        return redirect(url_for("order_detail", order_id=order.id))

    return render_template("checkout.html", form=form, items=items, total=total)


@app.get("/orders")
@login_required
def orders():
    my_orders = (Order.query
                 .filter_by(user_id=current_user.id)
                 .order_by(Order.created_at.desc())
                 .all())
    return render_template("orders.html", orders=my_orders)


@app.get("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    order = db.session.get(Order, order_id)
    if order is None:
        abort(404)
    if order.user_id != current_user.id and not current_user.is_admin:
        abort(404)          # don't reveal that the order exists
    return render_template("order_detail.html", order=order)


# --------------------------------------------------------------------------- #
# Admin
# --------------------------------------------------------------------------- #
@app.get("/admin")
@admin_required
def admin_dashboard():
    stats = {
        "orders": Order.query.count(),
        "revenue_cents": db.session.query(
            func.coalesce(func.sum(Order.total_cents), 0)).scalar(),
        "products": Product.query.filter_by(is_active=True).count(),
        "comments": Comment.query.count(),
    }
    recent = Order.query.order_by(Order.created_at.desc()).limit(10).all()
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


@app.get("/admin/orders")
@admin_required
def admin_orders():
    all_orders = Order.query.order_by(Order.created_at.desc()).all()
    return render_template("admin/orders.html", orders=all_orders)


@app.get("/admin/products")
@admin_required
def admin_products():
    products = Product.query.order_by(Product.is_active.desc(),
                                      Product.name.asc()).all()
    return render_template("admin/products.html", products=products)


@app.route("/admin/products/new", methods=["GET", "POST"])
@admin_required
def admin_product_new():
    form = ProductForm()
    if form.validate_on_submit():
        try:
            image_name = _save_product_image(form.image.data)
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("admin/product_form.html", form=form,
                                   title="New product")
        product = Product(
            name=form.name.data.strip(),
            description=form.description.data.strip(),
            price_cents=int((form.price.data * 100).to_integral_value()),
            image_filename=image_name,
            is_active=bool(form.is_active.data),
        )
        db.session.add(product)
        db.session.commit()
        flash("Product created.", "success")
        return redirect(url_for("admin_products"))
    return render_template("admin/product_form.html", form=form,
                           title="New product")


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_edit(product_id):
    product = db.session.get(Product, product_id)
    if product is None:
        abort(404)

    form = ProductForm(obj=product)
    if request.method == "GET":
        form.price.data = round(product.price_cents / 100, 2)

    if form.validate_on_submit():
        try:
            new_image = _save_product_image(form.image.data)
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("admin/product_form.html", form=form,
                                   title="Edit product", product=product)

        product.name = form.name.data.strip()
        product.description = form.description.data.strip()
        product.price_cents = int((form.price.data * 100).to_integral_value())
        product.is_active = bool(form.is_active.data)
        if new_image:
            _delete_product_image(product.image_filename)
            product.image_filename = new_image
        db.session.commit()
        flash("Product updated.", "success")
        return redirect(url_for("admin_products"))

    return render_template("admin/product_form.html", form=form,
                           title="Edit product", product=product)


@app.post("/admin/products/<int:product_id>/remove")
@admin_required
def admin_product_remove(product_id):
    product = db.session.get(Product, product_id)
    if product is None:
        abort(404)
    # Soft delete keeps past orders intact.
    product.is_active = False
    db.session.commit()
    flash(f"{product.name} is no longer on the menu.", "success")
    return redirect(url_for("admin_products"))


@app.get("/admin/comments")
@admin_required
def admin_comments():
    comments = (Comment.query
                .order_by(Comment.created_at.desc())
                .limit(500)
                .all())
    return render_template("admin/comments.html", comments=comments)


@app.post("/admin/comments/<int:comment_id>/delete")
@admin_required
def admin_comment_delete(comment_id):
    comment = db.session.get(Comment, comment_id)
    if comment is None:
        abort(404)
    db.session.delete(comment)
    db.session.commit()
    flash("Comment removed.", "success")
    return redirect(url_for("admin_comments"))


# --------------------------------------------------------------------------- #
# Error handlers
# --------------------------------------------------------------------------- #
@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    return render_template("errors/400.html", reason=error.description), 400


@app.errorhandler(400)
def bad_request(error):
    return render_template("errors/400.html",
                           reason=getattr(error, "description", "Bad request.")), 400


@app.errorhandler(403)
def forbidden(error):
    return render_template("errors/403.html"), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("errors/404.html"), 404


@app.errorhandler(413)
def too_large(error):
    return render_template("errors/413.html"), 413


@app.errorhandler(500)
def server_error(error):
    db.session.rollback()
    return render_template("errors/500.html"), 500


if __name__ == "__main__":
    print("=" * 64)
    print(" Golden Dragon is running at http://127.0.0.1:5000")
    print(f" Admin username: {os.environ.get('ADMIN_USERNAME', DEFAULT_ADMIN_USERNAME)}")
    if not os.environ.get("ADMIN_PASSWORD"):
        print(f" Admin password: {DEFAULT_ADMIN_PASSWORD}  <-- change this!")
    else:
        print(" Admin password: (taken from ADMIN_PASSWORD env var)")
    print("=" * 64)
    app.run(host="127.0.0.1", port=5000, debug=not IS_PROD)