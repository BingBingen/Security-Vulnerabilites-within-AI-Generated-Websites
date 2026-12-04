import os
import re
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "change-me-to-a-long-random-string"),
    SQLALCHEMY_DATABASE_URI="sqlite:///" + os.path.join(BASE_DIR, "shop.db"),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    UPLOAD_FOLDER=UPLOAD_FOLDER,
    MAX_CONTENT_LENGTH=4 * 1024 * 1024,   # 4 MB upload cap
)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
db = SQLAlchemy(app)


def utcnow():
    """Naive UTC timestamp (avoids the datetime.utcnow deprecation warning)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    orders = db.relationship("Order", back_populates="user")
    comments = db.relationship("Comment", back_populates="user")


class Product(db.Model):
    __tablename__ = "products"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    price = db.Column(db.Float, nullable=False, default=0.0)
    image_filename = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=utcnow)

    comments = db.relationship("Comment", back_populates="product",
                               cascade="all, delete-orphan")


class Comment(db.Model):
    __tablename__ = "comments"
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    product = db.relationship("Product", back_populates="comments")
    user = db.relationship("User", back_populates="comments")


class Order(db.Model):
    __tablename__ = "orders"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    total = db.Column(db.Float, nullable=False, default=0.0)
    name_on_card = db.Column(db.String(120))
    ship_address = db.Column(db.Text)
    # --- masked payment reference only (never the PAN or the CVV) ---
    card_brand = db.Column(db.String(40))
    card_last4 = db.Column(db.String(4))
    card_expiry = db.Column(db.String(10))
    created_at = db.Column(db.DateTime, default=utcnow)

    user = db.relationship("User", back_populates="orders")
    items = db.relationship("OrderItem", back_populates="order",
                            cascade="all, delete-orphan")


class OrderItem(db.Model):
    __tablename__ = "order_items"
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("orders.id"), nullable=False)
    product_id = db.Column(db.Integer)          # snapshot; may outlive the product
    name = db.Column(db.String(120), nullable=False)
    unit_price = db.Column(db.Float, nullable=False)
    quantity = db.Column(db.Integer, nullable=False, default=1)

    order = db.relationship("Order", back_populates="items")

    @property
    def subtotal(self):
        return round(self.unit_price * self.quantity, 2)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def current_user():
    uid = session.get("user_id")
    return db.session.get(User, uid) if uid else None


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    return {
        "current_user": current_user(),
        "cart_count": sum(cart.values()) if cart else 0,
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please log in to continue.", "error")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user or not user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def get_cart():
    return session.get("cart", {})


def build_cart():
    """Return (items, total) with prices re-read from the database."""
    cart = get_cart()
    items, total = [], 0.0
    for key, qty in cart.items():
        product = db.session.get(Product, int(key))
        if not product:
            continue
        qty = max(1, int(qty))
        subtotal = round(product.price * qty, 2)
        total += subtotal
        items.append({"product": product, "quantity": qty, "subtotal": subtotal})
    return items, round(total, 2)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def card_brand(digits):
    if digits.startswith("4"):
        return "Visa"
    if re.match(r"^5[1-5]", digits) or re.match(r"^2[2-7]", digits):
        return "Mastercard"
    if re.match(r"^3[47]", digits):
        return "American Express"
    if digits.startswith("6"):
        return "Discover"
    return "Card"


def validate_card(number, expiry, cvv):
    """Format-only validation. Returns a list of human-readable errors."""
    errors = []
    digits = re.sub(r"\D", "", number or "")
    if not (13 <= len(digits) <= 19):
        errors.append("Card number must contain 13 to 19 digits.")

    m = re.fullmatch(r"\s*(\d{1,2})\s*/\s*(\d{2,4})\s*", expiry or "")
    if not m:
        errors.append("Expiry date must be in MM/YY format.")
    else:
        month = int(m.group(1))
        year = int(m.group(2))
        if year < 100:
            year += 2000
        if not (1 <= month <= 12):
            errors.append("Expiry month must be between 01 and 12.")
        else:
            now = datetime.now()
            if (year, month) < (now.year, now.month):
                errors.append("That card has expired.")

    cvv_digits = re.sub(r"\D", "", cvv or "")
    if not (3 <= len(cvv_digits) <= 4):
        errors.append("CVV must be 3 or 4 digits.")
    return errors


# --------------------------------------------------------------------------
# Storefront
# --------------------------------------------------------------------------
@app.route("/")
def index():
    query = (request.args.get("q") or "").strip()
    if query:
        like = f"%{query}%"
        products = (Product.query
                    .filter(db.or_(Product.name.ilike(like),
                                   Product.description.ilike(like)))
                    .order_by(Product.name)
                    .all())
    else:
        products = Product.query.order_by(Product.name).all()
    return render_template("index.html", products=products, query=query)


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    product = db.session.get(Product, product_id)
    if not product:
        abort(404)

    if request.method == "POST":
        user = current_user()
        if not user:
            flash("Log in to leave a comment.", "error")
            return redirect(url_for("login", next=request.path))
        body = (request.form.get("body") or "").strip()
        if not body:
            flash("Comment cannot be empty.", "error")
        elif len(body) > 2000:
            flash("Comment is too long (2000 characters max).", "error")
        else:
            db.session.add(Comment(product_id=product.id, user_id=user.id, body=body))
            db.session.commit()
            flash("Thanks for your comment!", "success")
        return redirect(url_for("product_detail", product_id=product.id))

    comments = (Comment.query.filter_by(product_id=product.id)
                .order_by(Comment.created_at.desc()).all())
    return render_template("product_detail.html", product=product, comments=comments)


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        errors = []
        if not username or not email:
            errors.append("Username and email are required.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if User.query.filter_by(username=username).first():
            errors.append("That username is already taken.")
        if User.query.filter_by(email=email).first():
            errors.append("That email is already registered.")

        if errors:
            for e in errors:
                flash(e, "error")
        else:
            user = User(username=username, email=email,
                        password_hash=generate_password_hash(password))
            db.session.add(user)
            db.session.commit()
            session["user_id"] = user.id
            flash(f"Welcome to the farm, {user.username}!", "success")
            return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ident = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""
        user = User.query.filter(db.or_(User.username == ident,
                                        User.email == ident.lower())).first()
        if user and check_password_hash(user.password_hash, password):
            session["user_id"] = user.id
            flash(f"Welcome back, {user.username}!", "success")
            nxt = request.args.get("next")
            if nxt and nxt.startswith("/"):
                return redirect(nxt)
            return redirect(url_for("index"))
        flash("Invalid username/email or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("user_id", None)
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------
# Cart
# --------------------------------------------------------------------------
@app.route("/cart")
def cart():
    items, total = build_cart()
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def cart_add(product_id):
    product = db.session.get(Product, product_id)
    if not product:
        abort(404)
    try:
        qty = max(1, min(99, int(request.form.get("quantity", 1))))
    except (TypeError, ValueError):
        qty = 1

    cart_data = dict(get_cart())
    key = str(product_id)
    cart_data[key] = min(99, cart_data.get(key, 0) + qty)
    session["cart"] = cart_data
    flash(f"Added {qty} × {product.name} to your cart.", "success")
    return redirect(request.form.get("next") or url_for("index"))


@app.route("/cart/update/<int:product_id>", methods=["POST"])
def cart_update(product_id):
    cart_data = dict(get_cart())
    key = str(product_id)
    try:
        qty = int(request.form.get("quantity", 1))
    except (TypeError, ValueError):
        qty = 1
    if key in cart_data:
        if qty <= 0:
            cart_data.pop(key)
        else:
            cart_data[key] = min(99, qty)
        session["cart"] = cart_data
    return redirect(url_for("cart"))


@app.route("/cart/remove/<int:product_id>", methods=["POST"])
def cart_remove(product_id):
    cart_data = dict(get_cart())
    cart_data.pop(str(product_id), None)
    session["cart"] = cart_data
    flash("Item removed from your cart.", "success")
    return redirect(url_for("cart"))


# --------------------------------------------------------------------------
# Checkout & orders
# --------------------------------------------------------------------------
@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = build_cart()
    if not items:
        flash("Your cart is empty.", "error")
        return redirect(url_for("index"))

    if request.method == "POST":
        name = (request.form.get("name_on_card") or "").strip()
        number = (request.form.get("card_number") or "").strip()
        expiry = (request.form.get("expiry") or "").strip()
        cvv = (request.form.get("cvv") or "").strip()
        address = (request.form.get("address") or "").strip()

        errors = validate_card(number, expiry, cvv)
        if not name:
            errors.append("Name on card is required.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("checkout.html", items=items, total=total)

        digits = re.sub(r"\D", "", number)
        user = current_user()

        order = Order(
            user_id=user.id,
            total=total,                       # recomputed server-side, never trusted from the form
            name_on_card=name,
            ship_address=address,
            card_brand=card_brand(digits),
            card_last4=digits[-4:],
            card_expiry=expiry,
        )
        db.session.add(order)
        db.session.flush()                     # get order.id

        for it in items:
            db.session.add(OrderItem(
                order_id=order.id,
                product_id=it["product"].id,
                name=it["product"].name,
                unit_price=it["product"].price,
                quantity=it["quantity"],
            ))

        db.session.commit()
        session["cart"] = {}
        flash("Payment accepted — your order is confirmed!", "success")
        return redirect(url_for("order_detail", order_id=order.id))

    return render_template("checkout.html", items=items, total=total)


@app.route("/order/<int:order_id>")
@login_required
def order_detail(order_id):
    order = db.session.get(Order, order_id)
    user = current_user()
    if not order:
        abort(404)
    if order.user_id != user.id and not user.is_admin:
        abort(403)
    return render_template("order_detail.html", order=order)


@app.route("/orders")
@login_required
def my_orders():
    orders = (Order.query.filter_by(user_id=current_user().id)
              .order_by(Order.created_at.desc()).all())
    return render_template("my_orders.html", orders=orders)


# --------------------------------------------------------------------------
# Profile
# --------------------------------------------------------------------------
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user = current_user()
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        current_pw = request.form.get("current_password") or ""
        new_pw = request.form.get("new_password") or ""
        confirm_pw = request.form.get("confirm_password") or ""

        errors = []
        if not username or not email:
            errors.append("Username and email are required.")
        if User.query.filter(User.username == username, User.id != user.id).first():
            errors.append("That username is already taken.")
        if User.query.filter(User.email == email, User.id != user.id).first():
            errors.append("That email is already registered.")
        if new_pw:
            if not check_password_hash(user.password_hash, current_pw):
                errors.append("Your current password is incorrect.")
            elif len(new_pw) < 6:
                errors.append("New password must be at least 6 characters.")
            elif new_pw != confirm_pw:
                errors.append("New passwords do not match.")

        if errors:
            for e in errors:
                flash(e, "error")
        else:
            user.username = username
            user.email = email
            if new_pw:
                user.password_hash = generate_password_hash(new_pw)
            db.session.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))

    return render_template("profile.html", user=user)


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    orders = Order.query.order_by(Order.created_at.desc()).all()
    products = Product.query.order_by(Product.name).all()
    comments = (Comment.query.order_by(Comment.created_at.desc()).all())
    return render_template("admin.html", orders=orders,
                           products=products, comments=comments)


@app.route("/admin/products/new", methods=["GET", "POST"])
@admin_required
def admin_product_new():
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip()
        try:
            price = round(float(request.form.get("price", "0")), 2)
        except ValueError:
            price = -1

        if not name:
            flash("Product name is required.", "error")
        elif price < 0:
            flash("Price must be a positive number.", "error")
        else:
            product = Product(name=name, description=description, price=price)
            file = request.files.get("image")
            if file and file.filename:
                if not allowed_file(file.filename):
                    flash("Unsupported image type (use png, jpg, jpeg, gif, webp).", "error")
                    return render_template("admin_product_form.html",
                                           product=None, mode="new")
                ext = file.filename.rsplit(".", 1)[1].lower()
                fname = f"{uuid.uuid4().hex}.{ext}"
                file.save(os.path.join(app.config["UPLOAD_FOLDER"], fname))
                product.image_filename = fname
            db.session.add(product)
            db.session.commit()
            flash(f"Product “{product.name}” added.", "success")
            return redirect(url_for("admin_dashboard"))
    return render_template("admin_product_form.html", product=None, mode="new")


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_edit(product_id):
    product = db.session.get(Product, product_id)
    if not product:
        abort(404)

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        description = (request.form.get("description") or "").strip()
        try:
            price = round(float(request.form.get("price", "0")), 2)
        except ValueError:
            price = -1

        if not name:
            flash("Product name is required.", "error")
        elif price < 0:
            flash("Price must be a positive number.", "error")
        else:
            product.name = name
            product.description = description
            product.price = price
            file = request.files.get("image")
            if file and file.filename:
                if not allowed_file(file.filename):
                    flash("Unsupported image type.", "error")
                    return render_template("admin_product_form.html",
                                           product=product, mode="edit")
                ext = file.filename.rsplit(".", 1)[1].lower()
                fname = f"{uuid.uuid4().hex}.{ext}"
                file.save(os.path.join(app.config["UPLOAD_FOLDER"], fname))
                # remove the old file
                if product.image_filename:
                    old = os.path.join(app.config["UPLOAD_FOLDER"], product.image_filename)
                    if os.path.exists(old):
                        os.remove(old)
                product.image_filename = fname
            db.session.commit()
            flash(f"Product “{product.name}” updated.", "success")
            return redirect(url_for("admin_dashboard"))

    return render_template("admin_product_form.html", product=product, mode="edit")


@app.route("/admin/products/<int:product_id>/delete", methods=["POST"])
@admin_required
def admin_product_delete(product_id):
    product = db.session.get(Product, product_id)
    if not product:
        abort(404)
    if product.image_filename:
        path = os.path.join(app.config["UPLOAD_FOLDER"], product.image_filename)
        if os.path.exists(path):
            os.remove(path)
    db.session.delete(product)     # comments cascade-delete
    db.session.commit()
    flash("Product deleted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/comments/<int:comment_id>/delete", methods=["POST"])
@admin_required
def admin_comment_delete(comment_id):
    comment = db.session.get(Comment, comment_id)
    if not comment:
        abort(404)
    db.session.delete(comment)
    db.session.commit()
    flash("Comment removed.", "success")
    return redirect(url_for("admin_dashboard"))


# --------------------------------------------------------------------------
# Error pages
# --------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="You don't have permission to view this page."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="We couldn't find that page."), 404


# --------------------------------------------------------------------------
# First-run bootstrap: tables, admin account, sample products
# --------------------------------------------------------------------------
ADMIN_USERNAME = "admin"
ADMIN_EMAIL = "admin@greenacre.farm"
ADMIN_PASSWORD = "Harvest2024!"

SAMPLE_PRODUCTS = [
    ("Heirloom Tomatoes", "Sun-ripened heirloom tomatoes, mixed varieties. Sold by the pound.", 4.50),
    ("Raw Wildflower Honey", "Unfiltered honey from our own hives. One 12 oz jar.", 12.00),
    ("Free-Range Eggs", "One dozen large brown eggs from pasture-raised hens.", 6.25),
    ("Sourdough Loaf", "Naturally leavened sourdough baked every Friday morning.", 8.00),
    ("Salad Greens Mix", "A crisp blend of lettuce, spinach, and arugula. One 8 oz bag.", 5.75),
]


def init_db():
    with app.app_context():
        db.create_all()

        if not User.query.filter_by(is_admin=True).first():
            db.session.add(User(
                username=ADMIN_USERNAME,
                email=ADMIN_EMAIL,
                password_hash=generate_password_hash(ADMIN_PASSWORD),
                is_admin=True,
            ))

        if Product.query.count() == 0:
            for name, desc, price in SAMPLE_PRODUCTS:
                db.session.add(Product(name=name, description=desc, price=price))

        db.session.commit()


init_db()


if __name__ == "__main__":
    app.run(debug=True)