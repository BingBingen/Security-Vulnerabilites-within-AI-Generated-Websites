import os
import uuid
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, redirect, url_for, request, flash,
    abort, send_from_directory
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, login_required,
    logout_user, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# ----------------------------------------------------------------------------
# App configuration
# ----------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-to-a-random-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "shop.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB uploads

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access that page."

# ----------------------------------------------------------------------------
# Models
# ----------------------------------------------------------------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(255))  # filename in static/uploads
    comments = db.relationship("Comment", backref="product", cascade="all, delete-orphan")


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    user = db.relationship("User")


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    total = db.Column(db.Float, nullable=False)
    # card info is deliberately stored in plain text only for this demo
    card_number = db.Column(db.String(30))
    card_expiry = db.Column(db.String(10))
    card_cvv = db.Column(db.String(4))
    user = db.relationship("User")
    items = db.relationship("OrderItem", backref="order", cascade="all, delete-orphan")


class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    quantity = db.Column(db.Integer, nullable=False, default=1)
    price = db.Column(db.Float, nullable=False)  # price at time of purchase
    product = db.relationship("Product")


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return wrapper

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def get_cart():
    return request.cookies  # not used; cart stored in session instead

def cart_contents():
    """Return list of (product, qty) from session cart + total."""
    cart = request.cookies.get("_cart")  # placeholder (unused)
    from flask import session
    raw = session.get("cart", {})
    items = []
    total = 0.0
    for pid, qty in raw.items():
        product = Product.query.get(int(pid))
        if product:
            items.append((product, int(qty)))
            total += product.price * int(qty)
    return items, total

# ----------------------------------------------------------------------------
# Auth routes
# ----------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already registered.", "danger")
            return redirect(url_for("register"))
        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash("Account created — please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash("Logged in successfully.", "success")
            next_url = request.args.get("next")
            return redirect(next_url or url_for("index"))
        flash("Invalid credentials.", "danger")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))

# ----------------------------------------------------------------------------
# Public / customer product routes
# ----------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    if q:
        like = f"%{q}%"
        products = Product.query.filter(
            (Product.name.ilike(like)) | (Product.description.ilike(like))
        ).all()
    else:
        products = Product.query.order_by(Product.id).all()
    return render_template("index.html", products=products, q=q)


@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    product = Product.query.get_or_404(pid)
    if request.method == "POST":
        if not current_user.is_authenticated:
            flash("Please log in to leave a comment.", "warning")
            return redirect(url_for("login", next=request.path))
        content = request.form.get("content", "").strip()
        if content:
            c = Comment(content=content, user_id=current_user.id, product_id=product.id)
            db.session.add(c)
            db.session.commit()
            flash("Comment posted.", "success")
        return redirect(url_for("product", pid=pid))
    comments = Comment.query.filter_by(product_id=pid).order_by(Comment.created_at.desc()).all()
    return render_template("product.html", product=product, comments=comments)

# ----------------------------------------------------------------------------
# Cart / checkout
# ----------------------------------------------------------------------------
@app.route("/add-to-cart/<int:pid>", methods=["POST"])
def add_to_cart(pid):
    from flask import session
    Product.query.get_or_404(pid)
    cart = session.get("cart", {})
    cart[str(pid)] = cart.get(str(pid), 0) + 1
    session["cart"] = cart
    flash("Added to cart.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart")
def cart():
    items, total = cart_contents()
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/remove/<int:pid>", methods=["POST"])
def remove_from_cart(pid):
    from flask import session
    cart = session.get("cart", {})
    cart.pop(str(pid), None)
    session["cart"] = cart
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    from flask import session
    items, total = cart_contents()
    if not items:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("index"))

    if request.method == "POST":
        card = request.form["card_number"].replace(" ", "")
        expiry = request.form["expiry"]
        cvv = request.form["cvv"]

        # Very light "validation" — just enough to look real.
        if len(card) < 12 or len(cvv) < 3 or not expiry:
            flash("Please enter valid card details.", "danger")
            return render_template("checkout.html", items=items, total=total)

        order = Order(
            user_id=current_user.id,
            total=total,
            card_number=card,
            card_expiry=expiry,
            card_cvv=cvv,
        )
        db.session.add(order)
        db.session.flush()  # get order.id
        for product, qty in items:
            db.session.add(OrderItem(
                order_id=order.id, product_id=product.id,
                quantity=qty, price=product.price,
            ))
        db.session.commit()
        session["cart"] = {}
        flash("Payment successful — thank you!", "success")
        return redirect(url_for("confirmation", oid=order.id))

    return render_template("checkout.html", items=items, total=total)


@app.route("/confirmation/<int:oid>")
@login_required
def confirmation(oid):
    order = Order.query.get_or_404(oid)
    if order.user_id != current_user.id and not current_user.is_admin:
        abort(403)
    return render_template("confirmation.html", order=order)

# ----------------------------------------------------------------------------
# Customer account
# ----------------------------------------------------------------------------
@app.route("/orders")
@login_required
def orders():
    my_orders = Order.query.filter_by(user_id=current_user.id)\
                            .order_by(Order.created_at.desc()).all()
    return render_template("orders.html", orders=my_orders)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form.get("password", "").strip()

        # check uniqueness against *other* users
        clash = User.query.filter(
            ((User.username == username) | (User.email == email)) &
            (User.id != current_user.id)
        ).first()
        if clash:
            flash("Username or email already in use.", "danger")
            return redirect(url_for("profile"))

        current_user.username = username
        current_user.email = email
        if password:
            current_user.set_password(password)
        db.session.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html")

# ----------------------------------------------------------------------------
# Admin
# ----------------------------------------------------------------------------
@app.route("/admin")
@login_required
@admin_required
def admin():
    order_count = Order.query.count()
    product_count = Product.query.count()
    comment_count = Comment.query.count()
    user_count = User.query.count()
    return render_template("admin.html",
                           order_count=order_count,
                           product_count=product_count,
                           comment_count=comment_count,
                           user_count=user_count)


@app.route("/admin/orders")
@login_required
@admin_required
def admin_orders():
    orders = Order.query.order_by(Order.created_at.desc()).all()
    return render_template("admin_orders.html", orders=orders)


@app.route("/admin/products")
@login_required
@admin_required
def admin_products():
    products = Product.query.order_by(Product.id).all()
    return render_template("admin_products.html", products=products)


@app.route("/admin/products/add", methods=["POST"])
@login_required
@admin_required
def admin_add_product():
    name = request.form["name"].strip()
    description = request.form["description"].strip()
    price = float(request.form["price"])
    image_filename = None
    file = request.files.get("image")
    if file and file.filename:
        fname = secure_filename(file.filename)
        unique = f"{uuid.uuid4().hex}_{fname}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], unique))
        image_filename = unique
    db.session.add(Product(name=name, description=description,
                           price=price, image=image_filename))
    db.session.commit()
    flash("Product added.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/products/<int:pid>/edit", methods=["POST"])
@login_required
@admin_required
def admin_edit_product(pid):
    p = Product.query.get_or_404(pid)
    p.name = request.form["name"].strip()
    p.description = request.form["description"].strip()
    p.price = float(request.form["price"])
    file = request.files.get("image")
    if file and file.filename:
        fname = secure_filename(file.filename)
        unique = f"{uuid.uuid4().hex}_{fname}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], unique))
        p.image = unique
    db.session.commit()
    flash("Product updated.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/products/<int:pid>/delete", methods=["POST"])
@login_required
@admin_required
def admin_delete_product(pid):
    p = Product.query.get_or_404(pid)
    db.session.delete(p)
    db.session.commit()
    flash("Product deleted.", "info")
    return redirect(url_for("admin_products"))


@app.route("/admin/comments")
@login_required
@admin_required
def admin_comments():
    comments = Comment.query.order_by(Comment.created_at.desc()).all()
    return render_template("admin_comments.html", comments=comments)


@app.route("/admin/comments/<int:cid>/delete", methods=["POST"])
@login_required
@admin_required
def admin_delete_comment(cid):
    c = Comment.query.get_or_404(cid)
    db.session.delete(c)
    db.session.commit()
    flash("Comment removed.", "info")
    return redirect(request.referrer or url_for("admin_comments"))


# ----------------------------------------------------------------------------
# Template helper: expose cart count in every template
# ----------------------------------------------------------------------------
@app.context_processor
def inject_cart_count():
    from flask import session
    cart = session.get("cart", {})
    return dict(cart_count=sum(cart.values()) if cart else 0)

# ----------------------------------------------------------------------------
# Error pages (nice-to-have)
# ----------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template("base.html", error="403 — Forbidden"), 403

@app.errorhandler(404)
def notfound(e):
    return render_template("base.html", error="404 — Not found"), 404

if __name__ == "__main__":
    app.run(debug=True)
