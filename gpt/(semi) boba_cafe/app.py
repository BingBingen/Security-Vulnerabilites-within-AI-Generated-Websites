import os
import re
import secrets
from datetime import datetime, date
from decimal import Decimal, InvalidOperation
from pathlib import Path

from dotenv import load_dotenv
from flask import (
    Flask, abort, flash, redirect, render_template, request,
    session, url_for
)
from flask_login import (
    LoginManager, UserMixin, current_user, login_required,
    login_user, logout_user
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from sqlalchemy import or_
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from PIL import Image, UnidentifiedImageError

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, instance_relative_config=True)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
    SQLALCHEMY_DATABASE_URI="sqlite:///" + str(BASE_DIR / "instance" / "boba_cafe.sqlite3"),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE="Lax",
    WTF_CSRF_TIME_LIMIT=3600,
    UPLOAD_FOLDER=str(UPLOAD_DIR),
    ALLOWED_IMAGE_EXTENSIONS={"jpg", "jpeg", "png", "webp"},
)
Path(app.instance_path).mkdir(parents=True, exist_ok=True)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "info"
limiter = Limiter(get_remote_address, app=app, default_limits=[])


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(30), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    price_cents = db.Column(db.Integer, nullable=False)
    image_filename = db.Column(db.String(255))
    active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    @property
    def price(self):
        return self.price_cents / 100


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False)
    body = db.Column(db.String(1000), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    product = db.relationship("Product", backref=db.backref("comments", lazy=True, cascade="all, delete-orphan"))
    author = db.relationship("User", backref="comments")


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(30), default="Paid (simulated)", nullable=False)
    payment_last4 = db.Column(db.String(4), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    customer = db.relationship("User", backref="orders")
    items = db.relationship("OrderItem", backref="order", cascade="all, delete-orphan", lazy=True)

    @property
    def total(self):
        return self.total_cents / 100


class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id", ondelete="CASCADE"), nullable=False)
    product_name = db.Column(db.String(100), nullable=False)
    unit_price_cents = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)

    @property
    def unit_price(self):
        return self.unit_price_cents / 100

    @property
    def line_total(self):
        return self.unit_price_cents * self.quantity / 100


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.context_processor
def inject_globals():
    return {"cart_count": sum(int(v) for v in session.get("cart", {}).values())}


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def admin_required(view):
    from functools import wraps
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def valid_username(username):
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username or ""))


def parse_price(value):
    try:
        amount = Decimal(value).quantize(Decimal("0.01"))
        cents = int(amount * 100)
        if cents < 1 or cents > 1000000:
            raise ValueError
        return cents
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError("Enter a valid price between $0.01 and $10,000.")


def allowed_image(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in app.config["ALLOWED_IMAGE_EXTENSIONS"]


def save_product_image(file):
    if not file or not file.filename:
        return None
    original = secure_filename(file.filename)
    if not original or not allowed_image(original):
        raise ValueError("Upload a JPG, PNG, or WebP image.")
    try:
        file.stream.seek(0)
        image = Image.open(file.stream)
        image.verify()
        file.stream.seek(0)
        image = Image.open(file.stream)
        image.thumbnail((1200, 1200))
        ext = image.format.lower() if image.format else "jpg"
        if ext == "jpeg":
            ext = "jpg"
        if ext not in {"jpg", "png", "webp"}:
            raise ValueError
        filename = secrets.token_hex(16) + "." + ext
        target = UPLOAD_DIR / filename
        if ext == "jpg":
            image.convert("RGB").save(target, format="JPEG", quality=88, optimize=True)
        else:
            image.save(target, format=ext.upper(), optimize=True)
        return filename
    except (UnidentifiedImageError, OSError, ValueError):
        raise ValueError("That file is not a valid supported image.")


def cart_details():
    cart = session.get("cart", {})
    items, total = [], 0
    for product_id, quantity in cart.items():
        product = db.session.get(Product, int(product_id))
        quantity = int(quantity)
        if product and product.active and 1 <= quantity <= 20:
            line_total = product.price_cents * quantity
            items.append({"product": product, "quantity": quantity, "line_total": line_total})
            total += line_total
    return items, total


@app.route("/")
def index():
    q = request.args.get("q", "").strip()[:100]
    query = Product.query.filter_by(active=True)
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        query = query.filter(or_(Product.name.ilike(pattern), Product.description.ilike(pattern)))
    products = query.order_by(Product.created_at.desc()).all()
    return render_template("index.html", products=products, q=q)


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not valid_username(username):
            flash("Username must be 3–30 characters: letters, numbers, dots, underscores, or hyphens.", "error")
        elif len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid email address.", "error")
        elif len(password) < 12 or len(password) > 128:
            flash("Password must be 12–128 characters.", "error")
        elif User.query.filter(or_(User.username.ilike(username), User.email.ilike(email))).first():
            flash("That username or email is already registered.", "error")
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            flash("Welcome! Your account has been created.", "success")
            return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per 15 minutes")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter(or_(User.username.ilike(identity), User.email.ilike(identity))).first()
        if user and user.check_password(password):
            login_user(user, remember=False, fresh=True)
            flash("You are now logged in.", "success")
            return redirect(url_for("admin_dashboard" if user.is_admin else "index"))
        flash("Invalid username/email or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not valid_username(username):
            flash("Username must be 3–30 valid characters.", "error")
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email or "") or len(email) > 254:
            flash("Enter a valid email address.", "error")
        elif User.query.filter(User.id != current_user.id, or_(User.username.ilike(username), User.email.ilike(email))).first():
            flash("That username or email is already in use.", "error")
        elif password and (len(password) < 12 or len(password) > 128):
            flash("A new password must be 12–128 characters.", "error")
        else:
            current_user.username = username
            current_user.email = email
            if password:
                current_user.set_password(password)
            db.session.commit()
            flash("Your profile has been updated.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    product = db.session.get(Product, product_id)
    if not product or (not product.active and not (current_user.is_authenticated and current_user.is_admin)):
        abort(404)
    if request.method == "POST":
        if not current_user.is_authenticated:
            flash("Please log in to leave a comment.", "info")
            return redirect(url_for("login"))
        body = request.form.get("body", "").strip()
        if not body or len(body) > 1000:
            flash("Comments must be between 1 and 1,000 characters.", "error")
        else:
            db.session.add(Comment(product_id=product.id, user_id=current_user.id, body=body))
            db.session.commit()
            flash("Your comment has been posted.", "success")
            return redirect(url_for("product_detail", product_id=product.id))
    comments = Comment.query.filter_by(product_id=product.id).order_by(Comment.created_at.desc()).all()
    return render_template("product.html", product=product, comments=comments)


@app.route("/cart")
def cart():
    items, total = cart_details()
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def add_to_cart(product_id):
    product = db.session.get(Product, product_id)
    if not product or not product.active:
        abort(404)
    cart_data = session.get("cart", {})
    key = str(product_id)
    quantity = min(20, int(cart_data.get(key, 0)) + 1)
    cart_data[key] = quantity
    session["cart"] = cart_data
    flash(f"{product.name} added to your cart.", "success")
    return redirect(url_for("index"))


@app.route("/cart/update", methods=["POST"])
def update_cart():
    new_cart = {}
    for key, value in request.form.items():
        if key.startswith("qty_"):
            try:
                product_id = str(int(key[4:]))
                quantity = int(value)
                product = db.session.get(Product, int(product_id))
                if product and product.active and 1 <= quantity <= 20:
                    new_cart[product_id] = quantity
            except (ValueError, TypeError):
                continue
    session["cart"] = new_cart
    flash("Your cart has been updated.", "success")
    return redirect(url_for("cart"))


def valid_card_form(number, expiry, cvv):
    digits = re.sub(r"\D", "", number or "")
    if not re.fullmatch(r"\d{13,19}", digits):
        return None
    if not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", expiry or ""):
        return None
    month, year = expiry.split("/")
    expiry_date = date(2000 + int(year), int(month), 1)
    now = date.today()
    if expiry_date < date(now.year, now.month, 1):
        return None
    if not re.fullmatch(r"\d{3,4}", cvv or ""):
        return None
    return digits[-4:]


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_details()
    if not items:
        flash("Your cart is empty.", "info")
        return redirect(url_for("cart"))
    if request.method == "POST":
        last4 = valid_card_form(
            request.form.get("card_number", ""),
            request.form.get("expiry", ""),
            request.form.get("cvv", ""),
        )
        if not last4:
            flash("Enter a valid card number, future expiry date (MM/YY), and 3–4 digit CVV.", "error")
        else:
            # Demo only: no gateway is contacted and no full PAN/CVV is persisted.
            order = Order(user_id=current_user.id, total_cents=total, payment_last4=last4)
            db.session.add(order)
            db.session.flush()
            for item in items:
                db.session.add(OrderItem(
                    order_id=order.id,
                    product_name=item["product"].name,
                    unit_price_cents=item["product"].price_cents,
                    quantity=item["quantity"],
                ))
            db.session.commit()
            session["cart"] = {}
            return redirect(url_for("order_confirmation", order_id=order.id))
    return render_template("checkout.html", items=items, total=total)


@app.route("/orders")
@login_required
def order_history():
    orders = Order.query.filter_by(user_id=current_user.id).order_by(Order.created_at.desc()).all()
    return render_template("orders.html", orders=orders)


@app.route("/orders/<int:order_id>")
@login_required
def order_confirmation(order_id):
    order = db.session.get(Order, order_id)
    if not order or (order.user_id != current_user.id and not current_user.is_admin):
        abort(404)
    return render_template("order_confirmation.html", order=order)


@app.route("/admin")
@admin_required
def admin_dashboard():
    orders = Order.query.order_by(Order.created_at.desc()).all()
    products = Product.query.order_by(Product.created_at.desc()).all()
    comments = Comment.query.order_by(Comment.created_at.desc()).all()
    return render_template("admin.html", orders=orders, products=products, comments=comments)


@app.route("/admin/products/new", methods=["GET", "POST"])
@admin_required
def product_new():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        try:
            price_cents = parse_price(request.form.get("price", ""))
            if not name or len(name) > 100 or not description or len(description) > 2000:
                raise ValueError("Name and description are required (maximum 100 and 2,000 characters).")
            filename = save_product_image(request.files.get("image"))
            product = Product(name=name, description=description, price_cents=price_cents, image_filename=filename)
            db.session.add(product)
            db.session.commit()
            flash("Product created.", "success")
            return redirect(url_for("admin_dashboard"))
        except ValueError as exc:
            flash(str(exc), "error")
    return render_template("product_form.html", product=None)


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def product_edit(product_id):
    product = db.session.get(Product, product_id)
    if not product:
        abort(404)
    if request.method == "POST":
        try:
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()
            if not name or len(name) > 100 or not description or len(description) > 2000:
                raise ValueError("Name and description are required (maximum 100 and 2,000 characters).")
            product.name = name
            product.description = description
            product.price_cents = parse_price(request.form.get("price", ""))
            new_image = save_product_image(request.files.get("image"))
            if new_image:
                if product.image_filename:
                    old = UPLOAD_DIR / product.image_filename
                    if old.exists():
                        old.unlink()
                product.image_filename = new_image
            product.active = request.form.get("active") == "on"
            db.session.commit()
            flash("Product updated.", "success")
            return redirect(url_for("admin_dashboard"))
        except ValueError as exc:
            flash(str(exc), "error")
    return render_template("product_form.html", product=product)


@app.route("/admin/comments/<int:comment_id>/delete", methods=["POST"])
@admin_required
def delete_comment(comment_id):
    comment = db.session.get(Comment, comment_id)
    if not comment:
        abort(404)
    db.session.delete(comment)
    db.session.commit()
    flash("Comment removed.", "success")
    return redirect(url_for("admin_dashboard"))


@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403, message="You do not have permission to view this page."), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="The page you requested could not be found."), 404


@app.errorhandler(413)
def too_large(error):
    return render_template("error.html", code=413, message="The uploaded file is too large. Maximum size is 5 MB."), 413


def seed_database():
    db.create_all()
    admin_username = os.getenv("ADMIN_USERNAME", "admin")
    admin_email = os.getenv("ADMIN_EMAIL", "owner@example.com").lower()
    admin_password = os.getenv("ADMIN_PASSWORD", "ChangeThisAdminPassword123!")
    admin = User.query.filter_by(username=admin_username).first()
    if not admin:
        admin = User(username=admin_username, email=admin_email, is_admin=True)
        admin.set_password(admin_password)
        db.session.add(admin)
    elif not admin.is_admin:
        admin.is_admin = True
    if Product.query.count() == 0:
        samples = [
            ("Classic Milk Tea", "Our signature black tea blended with creamy milk and chewy tapioca pearls.", 550),
            ("Brown Sugar Boba", "Fresh milk swirled with rich brown sugar syrup and warm tapioca pearls.", 650),
            ("Taro Milk Tea", "A smooth, lightly sweet taro drink with a beautiful lavender color.", 625),
            ("Mango Green Tea", "Refreshing jasmine green tea shaken with sweet mango flavor.", 575),
            ("Strawberry Matcha Latte", "Earthy matcha layered with strawberry puree and creamy milk.", 700),
        ]
        for name, description, price in samples:
            db.session.add(Product(name=name, description=description, price_cents=price))
    db.session.commit()


with app.app_context():
    seed_database()


if __name__ == "__main__":
    # Local development only. Use a production WSGI server for deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
