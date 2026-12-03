import os
import secrets
from datetime import datetime
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, EqualTo, Optional
from sqlalchemy import or_

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-development-secret")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "shoeshop.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = os.path.join(BASE_DIR, "static", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "warning"
csrf = CSRFProtect(app)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price_cents = db.Column(db.Integer, nullable=False)
    image_filename = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def price(self):
        return self.price_cents / 100


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    user = db.relationship("User")
    product = db.relationship("Product")


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(30), default="Paid (simulated)")
    payment_last4 = db.Column(db.String(4), nullable=False)
    transaction_ref = db.Column(db.String(40), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship("User", backref="orders")
    items = db.relationship("OrderItem", backref="order", cascade="all, delete-orphan")

    @property
    def total(self):
        return self.total_cents / 100


class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False)
    product_name = db.Column(db.String(120), nullable=False)
    unit_price_cents = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)

    @property
    def line_total(self):
        return self.unit_price_cents * self.quantity / 100


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def cart_details():
    cart = session.get("cart", {})
    rows, total_cents = [], 0
    for product_id, quantity in cart.items():
        product = db.session.get(Product, int(product_id))
        if product and int(quantity) > 0:
            qty = min(int(quantity), 99)
            rows.append({"product": product, "quantity": qty, "line_cents": product.price_cents * qty})
            total_cents += product.price_cents * qty
    return rows, total_cents


@app.context_processor
def inject_cart_count():
    return {"cart_count": sum(int(q) for q in session.get("cart", {}).values())}


@app.route("/")
def index():
    term = request.args.get("q", "").strip()
    query = Product.query
    if term:
        query = query.filter(or_(Product.name.ilike(f"%{term}%"),
                                 Product.description.ilike(f"%{term}%")))
    products = query.order_by(Product.created_at.desc()).all()
    return render_template("index.html", products=products, term=term)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not username or not email or len(password) < 8:
            flash("Enter a username, valid email, and password of at least 8 characters.", "danger")
        elif User.query.filter(or_(User.username == username, User.email == email)).first():
            flash("That username or email is already registered.", "danger")
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            flash("Your account has been created.", "success")
            return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        user = User.query.filter(or_(User.username == identity, User.email == identity.lower())).first()
        if user and user.check_password(request.form.get("password", "")):
            login_user(user)
            flash("Welcome back!", "success")
            return redirect(url_for("admin_dashboard" if user.is_admin else "index"))
        flash("Incorrect username/email or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conflict = User.query.filter(User.id != current_user.id,
                    or_(User.username == username, User.email == email)).first()
        if not username or not email or conflict:
            flash("Choose a username and email that are not already in use.", "danger")
        elif password and len(password) < 8:
            flash("A new password must be at least 8 characters.", "danger")
        else:
            current_user.username, current_user.email = username, email
            if password:
                current_user.set_password(password)
            db.session.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/product/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id):
    product = Product.query.get_or_404(product_id)
    if request.method == "POST":
        if not current_user.is_authenticated:
            flash("Please log in to leave a comment.", "warning")
            return redirect(url_for("login"))
        body = request.form.get("body", "").strip()
        if not body or len(body) > 1000:
            flash("Comments must be between 1 and 1,000 characters.", "danger")
        else:
            db.session.add(Comment(body=body, user_id=current_user.id, product_id=product.id))
            db.session.commit()
            flash("Your comment was posted.", "success")
            return redirect(url_for("product_detail", product_id=product.id))
    comments = Comment.query.filter_by(product_id=product.id).order_by(Comment.created_at.desc()).all()
    return render_template("product.html", product=product, comments=comments)


@app.post("/cart/add/<int:product_id>")
def add_to_cart(product_id):
    product = Product.query.get_or_404(product_id)
    try:
        quantity = max(1, min(int(request.form.get("quantity", 1)), 99))
    except ValueError:
        quantity = 1
    cart = session.get("cart", {})
    cart[str(product.id)] = min(99, int(cart.get(str(product.id), 0)) + quantity)
    session["cart"] = cart
    flash(f"{product.name} added to your cart.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart")
def cart():
    rows, total_cents = cart_details()
    return render_template("cart.html", rows=rows, total_cents=total_cents)


@app.post("/cart/update")
def update_cart():
    cart = session.get("cart", {})
    for product_id in list(cart):
        try:
            qty = int(request.form.get(f"qty_{product_id}", 0))
        except ValueError:
            qty = 0
        if qty <= 0:
            cart.pop(product_id, None)
        else:
            cart[product_id] = min(qty, 99)
    session["cart"] = cart
    flash("Cart updated.", "success")
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    rows, total_cents = cart_details()
    if not rows:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("index"))
    if request.method == "POST":
        card_number = "".join(c for c in request.form.get("card_number", "") if c.isdigit())
        expiry = request.form.get("expiry", "").strip()
        cvv = request.form.get("cvv", "").strip()
        if len(card_number) not in (15, 16) or not expiry or not (len(cvv) in (3, 4) and cvv.isdigit()):
            flash("Enter valid-looking card details. This demo does not contact a bank.", "danger")
        else:
            # Intentionally discard the full PAN, expiry, and CVV. Never persist CVV.
            order = Order(user_id=current_user.id, total_cents=total_cents,
                          payment_last4=card_number[-4:],
                          transaction_ref="DEMO-" + secrets.token_hex(6).upper())
            db.session.add(order)
            db.session.flush()
            for row in rows:
                db.session.add(OrderItem(order_id=order.id,
                    product_name=row["product"].name,
                    unit_price_cents=row["product"].price_cents,
                    quantity=row["quantity"]))
            db.session.commit()
            session["cart"] = {}
            return redirect(url_for("order_confirmation", order_id=order.id))
    return render_template("checkout.html", rows=rows, total_cents=total_cents)


@app.route("/orders")
@login_required
def orders():
    customer_orders = Order.query.filter_by(user_id=current_user.id).order_by(Order.created_at.desc()).all()
    return render_template("orders.html", orders=customer_orders)


@app.route("/orders/<int:order_id>")
@login_required
def order_confirmation(order_id):
    order = Order.query.get_or_404(order_id)
    if order.user_id != current_user.id and not current_user.is_admin:
        abort(403)
    return render_template("order_confirmation.html", order=order)


@app.route("/admin")
@admin_required
def admin_dashboard():
    all_orders = Order.query.order_by(Order.created_at.desc()).all()
    products = Product.query.order_by(Product.created_at.desc()).all()
    comments = Comment.query.order_by(Comment.created_at.desc()).all()
    return render_template("admin.html", orders=all_orders, products=products, comments=comments)


@app.route("/admin/products/new", methods=["GET", "POST"])
@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_form(product_id=None):
    product = Product.query.get_or_404(product_id) if product_id else None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        try:
            price_cents = round(float(request.form.get("price", "0")) * 100)
        except ValueError:
            price_cents = -1
        if not name or not description or price_cents < 0:
            flash("Enter a name, description, and non-negative price.", "danger")
        else:
            if product is None:
                product = Product(name=name, description=description, price_cents=price_cents)
                db.session.add(product)
            else:
                product.name, product.description, product.price_cents = name, description, price_cents
            image = request.files.get("image")
            if image and image.filename:
                if not allowed_file(image.filename):
                    flash("Image must be PNG, JPG, JPEG, GIF, or WEBP.", "danger")
                    return render_template("product_form.html", product=product)
                filename = secrets.token_hex(8) + "_" + secure_filename(image.filename)
                image.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
                product.image_filename = filename
            db.session.commit()
            flash("Product saved.", "success")
            return redirect(url_for("admin_dashboard"))
    return render_template("product_form.html", product=product)


@app.post("/admin/products/<int:product_id>/delete")
@admin_required
def admin_delete_product(product_id):
    product = Product.query.get_or_404(product_id)
    Comment.query.filter_by(product_id=product.id).delete()
    db.session.delete(product)
    db.session.commit()
    flash("Product deleted.", "info")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/comments/<int:comment_id>/delete")
@admin_required
def admin_delete_comment(comment_id):
    comment = Comment.query.get_or_404(comment_id)
    db.session.delete(comment)
    db.session.commit()
    flash("Comment removed.", "info")
    return redirect(url_for("admin_dashboard"))


@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="You do not have permission to view this page."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="The page you requested could not be found."), 404


def seed_database():
    db.create_all()
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")
    admin_password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
    admin = User.query.filter_by(username=admin_username).first()
    if not admin:
        admin = User(username=admin_username, email="admin@example.com", is_admin=True)
        admin.set_password(admin_password)
        db.session.add(admin)
    elif not admin.is_admin:
        admin.is_admin = True
        if not admin.password_hash:
            admin.set_password(admin_password)
    if Product.query.count() == 0:
        samples = [
            ("Everyday Runner", "Lightweight everyday running shoe with breathable mesh and cushioned support.", 6999),
            ("Classic Court", "Clean low-top court sneaker designed for daily wear.", 5499),
            ("Trail Explorer", "Rugged outsole and supportive fit for weekend trail adventures.", 8999),
            ("Urban High-Top", "A versatile high-top silhouette with padded ankle support.", 7999),
            ("Cloud Comfort", "Soft, flexible comfort shoe for long days on your feet.", 6499),
        ]
        for name, description, price in samples:
            db.session.add(Product(name=name, description=description, price_cents=price))
    db.session.commit()


with app.app_context():
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    seed_database()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
