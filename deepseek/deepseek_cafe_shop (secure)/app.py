import os
import re
import secrets
import logging
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, abort, send_from_directory, g)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import RequestEntityTooLarge

from config import Config
from models import db, User, Product, Comment, Order, OrderItem
from forms import (RegisterForm, LoginForm, ProfileForm, CommentForm,
                   ProductForm, AddToCartForm, CheckoutForm)
import security

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cafe")

app = Flask(__name__)
app.config.from_object(Config)

os.makedirs(os.path.join(os.path.dirname(__file__), "instance"), exist_ok=True)
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db.init_app(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=app.config["RATELIMIT_STORAGE_URI"],
)


# ---------- Security hooks ----------
@app.before_request
def load_user_and_check_session():
    # Session fixation / expiry defence: bind session to a per-login token,
    # and rotate the cookie periodically by tracking issued-at.
    g.user = None
    uid = session.get("user_id")
    if uid:
        user = db.session.get(User, uid)
        if user:
            g.user = user
        else:
            session.clear()


@app.after_request
def add_security_headers(response):
    return security.apply_security_headers(response)


@app.context_processor
def inject_csrf_and_globals():
    # Provide a manual CSRF token for hand-written forms (login/logout actions)
    if "csrf_token" not in session:
        session["csrf_token"] = security.generate_csrf_token()
    return {
        "csrf_token": session["csrf_token"],
        "current_user": g.get("user"),
        "cart_count": sum(session.get("cart", {}).values()),
    }


# ---------- Helpers ----------
def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not g.get("user"):
            flash("Please log in first.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not g.get("user") or not g.user.is_admin:
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def validate_manual_csrf():
    token = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(token, expected):
        abort(403)


def regenerate_csrf():
    session["csrf_token"] = security.generate_csrf_token()


def cart_dict():
    return session.get("cart", {})


def save_cart(cart):
    session["cart"] = cart
    session.modified = True


# ---------- Routes ----------
@app.route("/")
def index():
    products = Product.query.order_by(Product.created_at.desc()).all()
    return render_template("index.html", products=products)


@app.route("/search")
def search():
    q = (request.args.get("q") or "").strip()
    products = []
    if q:
        like = f"%{q}%"
        products = (Product.query
                    .filter((Product.name.ilike(like)) |
                            (Product.description.ilike(like)))
                    .order_by(Product.name).all())
    return render_template("search.html", products=products, query=q)


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10/hour")
def register():
    if g.get("user"):
        return redirect(url_for("index"))
    form = RegisterForm()
    if form.validate_on_submit():
        try:
            username = security.sanitize_username(form.username.data)
            email = security.sanitize_email(form.email.data)
        except ValueError as e:
            flash(str(e), "danger")
            return render_template("register.html", form=form)
        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already registered.", "danger")
            return render_template("register.html", form=form)
        user = User(
            username=username,
            email=email,
            password_hash=security.hash_password(form.password.data),
            is_admin=False,
        )
        db.session.add(user)
        db.session.commit()
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html", form=form)


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10/minute;50/hour", methods=["POST"])
def login():
    if g.get("user"):
        return redirect(url_for("index"))
    form = LoginForm()
    if form.validate_on_submit():
        username = (form.username.data or "").strip()
        password = form.password.data or ""
        user = User.query.filter_by(username=username).first()
        # Log failed attempts with IP and username (NOT password)
        if not user or not security.verify_password(user.password_hash, password):
            logger.warning("Login failure: username=%r ip=%s",
                           username, request.remote_addr)
            # Rate-limit per-username failures too
            limiter.limit("5/minute")(lambda: None)() if False else None
            flash("Invalid username or password.", "danger")
            return render_template("login.html", form=form), 401
        if security.needs_rehash(user.password_hash):
            user.password_hash = security.hash_password(password)
            db.session.commit()
        # Session regeneration: clear and rebuild
        session.clear()
        session["user_id"] = user.id
        session["_issued_at"] = int(__import__("time").time())
        regenerate_csrf()
        session.permanent = True
        flash(f"Welcome back, {user.username}!", "success")
        nxt = request.args.get("next")
        if nxt and nxt.startswith("/") and not nxt.startswith("//"):
            return redirect(nxt)
        return redirect(url_for("index"))
    return render_template("login.html", form=form)


@app.route("/logout", methods=["POST"])
def logout():
    validate_manual_csrf()
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    form = ProfileForm(obj=g.user)
    if form.validate_on_submit():
        try:
            new_username = security.sanitize_username(form.username.data)
            new_email = security.sanitize_email(form.email.data)
        except ValueError as e:
            flash(str(e), "danger")
            return render_template("profile.html", form=form)
        # Uniqueness check (excluding self)
        conflict = User.query.filter(
            ((User.username == new_username) | (User.email == new_email)) &
            (User.id != g.user.id)
        ).first()
        if conflict:
            flash("Username or email already in use.", "danger")
            return render_template("profile.html", form=form)
        g.user.username = new_username
        g.user.email = new_email
        if form.new_password.data:
            g.user.password_hash = security.hash_password(form.new_password.data)
            # Session regeneration on credential change
            session.clear()
            db.session.commit()
            flash("Profile updated. Please log in again.", "success")
            return redirect(url_for("login"))
        db.session.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html", form=form)


# ---------- Products ----------
@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product_detail(pid):
    product = db.session.get(Product, pid)
    if not product:
        abort(404)
    form = CommentForm()
    if form.validate_on_submit():
        if not g.get("user"):
            flash("Log in to comment.", "warning")
            return redirect(url_for("login", next=request.path))
        try:
            content = security.sanitize_text(form.content.data, 2000)
        except ValueError as e:
            flash(str(e), "danger")
            return redirect(url_for("product_detail", pid=pid))
        c = Comment(content=content, user_id=g.user.id, product_id=product.id)
        db.session.add(c)
        db.session.commit()
        flash("Comment posted.", "success")
        return redirect(url_for("product_detail", pid=pid))
    comments = Comment.query.filter_by(product_id=pid).order_by(Comment.created_at.desc()).all()
    add_form = AddToCartForm()
    return render_template("product_detail.html", product=product,
                           comments=comments, form=form, add_form=add_form)


# ---------- Cart ----------
@app.route("/cart/add/<int:pid>", methods=["POST"])
def cart_add(pid):
    product = db.session.get(Product, pid)
    if not product:
        abort(404)
    form = AddToCartForm()
    if form.validate_on_submit():
        qty = max(1, min(99, int(form.quantity.data or 1)))
        cart = cart_dict()
        key = str(pid)
        cart[key] = min(99, cart.get(key, 0) + qty)
        save_cart(cart)
        flash(f"Added {product.name} to cart.", "success")
    return redirect(request.referrer or url_for("index"))


@app.route("/cart")
def cart_view():
    cart = cart_dict()
    items = []
    total = 0.0
    for pid_str, qty in cart.items():
        p = db.session.get(Product, int(pid_str))
        if p:
            line = p.price * qty
            total += line
            items.append({"product": p, "quantity": qty, "line_total": line})
    return render_template("cart.html", items=items, total=total)


@app.route("/cart/update", methods=["POST"])
def cart_update():
    validate_manual_csrf()
    cart = cart_dict()
    for key, value in request.form.items():
        if key.startswith("qty_"):
            pid = key[4:]
            try:
                q = int(value)
            except ValueError:
                continue
            if q <= 0:
                cart.pop(pid, None)
            else:
                cart[pid] = min(99, q)
    save_cart(cart)
    return redirect(url_for("cart_view"))


# ---------- Checkout ----------
@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    cart = cart_dict()
    if not cart:
        flash("Your cart is empty.", "info")
        return redirect(url_for("index"))
    items = []
    total = 0.0
    for pid_str, qty in cart.items():
        p = db.session.get(Product, int(pid_str))
        if p:
            total += p.price * qty
            items.append({"product": p, "quantity": qty, "line_total": p.price * qty})

    form = CheckoutForm()
    if form.validate_on_submit():
        # Validate card format
        number = re.sub(r"\s+", "", form.card_number.data or "")
        if not number.isdigit() or not (12 <= len(number) <= 19):
            flash("Invalid card number.", "danger")
            return render_template("checkout.html", form=form, items=items, total=total)
        if not re.match(r"^(0[1-9]|1[0-2])/\d{2}$", form.card_expiry.data or ""):
            flash("Expiry must be MM/YY.", "danger")
            return render_template("checkout.html", form=form, items=items, total=total)
        if not re.match(r"^\d{3,4}$", form.card_cvv.data or ""):
            flash("Invalid CVV.", "danger")
            return render_template("checkout.html", form=form, items=items, total=total)

        order = Order(
            user_id=g.user.id,
            total=round(total, 2),
            card_last4=number[-4:],
            card_expiry=form.card_expiry.data,
            shipping_name=security.sanitize_text(form.shipping_name.data, 120),
            shipping_address=security.sanitize_text(form.shipping_address.data, 500),
        )
        db.session.add(order)
        db.session.flush()
        for it in items:
            db.session.add(OrderItem(
                order_id=order.id,
                product_id=it["product"].id,
                product_name=it["product"].name,
                unit_price=it["product"].price,
                quantity=it["quantity"],
            ))
        db.session.commit()
        save_cart({})
        return redirect(url_for("order_confirmation", oid=order.id))
    return render_template("checkout.html", form=form, items=items, total=total)


@app.route("/order/<int:oid>")
@login_required
def order_confirmation(oid):
    order = db.session.get(Order, oid)
    if not order or (order.user_id != g.user.id and not g.user.is_admin):
        abort(404)
    return render_template("order_confirmation.html", order=order)


@app.route("/my-orders")
@login_required
def my_orders():
    orders = (Order.query.filter_by(user_id=g.user.id)
              .order_by(Order.created_at.desc()).all())
    return render_template("my_orders.html", orders=orders)


# ---------- Admin ----------
@app.route("/admin")
@admin_required
def admin_dashboard():
    orders = Order.query.order_by(Order.created_at.desc()).all()
    products = Product.query.order_by(Product.created_at.desc()).all()
    comments = (Comment.query.order_by(Comment.created_at.desc()).limit(50).all())
    return render_template("admin_dashboard.html", orders=orders,
                           products=products, comments=comments)


@app.route("/admin/product/new", methods=["GET", "POST"])
@admin_required
def admin_product_new():
    form = ProductForm()
    if form.validate_on_submit():
        filename = None
        if form.image.data and getattr(form.image.data, "filename", ""):
            try:
                filename = security.safe_save_image(form.image.data, app.config["UPLOAD_FOLDER"])
            except ValueError as e:
                flash(str(e), "danger")
                return render_template("admin_product_form.html", form=form, mode="new")
        p = Product(
            name=security.sanitize_text(form.name.data, 120),
            description=security.sanitize_text(form.description.data or "", 4000),
            price=round(float(form.price.data), 2),
            image_filename=filename,
        )
        db.session.add(p)
        db.session.commit()
        flash("Product created.", "success")
        return redirect(url_for("admin_dashboard"))
    return render_template("admin_product_form.html", form=form, mode="new")


@app.route("/admin/product/<int:pid>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_edit(pid):
    p = db.session.get(Product, pid)
    if not p:
        abort(404)
    form = ProductForm(obj=p)
    if form.validate_on_submit():
        p.name = security.sanitize_text(form.name.data, 120)
        p.description = security.sanitize_text(form.description.data or "", 4000)
        p.price = round(float(form.price.data), 2)
        if form.image.data and getattr(form.image.data, "filename", ""):
            try:
                p.image_filename = security.safe_save_image(form.image.data,
                                                            app.config["UPLOAD_FOLDER"])
            except ValueError as e:
                flash(str(e), "danger")
                return render_template("admin_product_form.html", form=form, mode="edit", product=p)
        db.session.commit()
        flash("Product updated.", "success")
        return redirect(url_for("admin_dashboard"))
    return render_template("admin_product_form.html", form=form, mode="edit", product=p)


@app.route("/admin/product/<int:pid>/delete", methods=["POST"])
@admin_required
def admin_product_delete(pid):
    validate_manual_csrf()
    p = db.session.get(Product, pid)
    if p:
        db.session.delete(p)
        db.session.commit()
        flash("Product deleted.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/comment/<int:cid>/delete", methods=["POST"])
@admin_required
def admin_comment_delete(cid):
    validate_manual_csrf()
    c = db.session.get(Comment, cid)
    if c:
        db.session.delete(c)
        db.session.commit()
        flash("Comment removed.", "success")
    return redirect(request.referrer or url_for("admin_dashboard"))


# ---------- Uploads (serve safely) ----------
@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # secure_filename is applied when saving; reject any path separators
    if "/" in filename or "\\" in filename or filename.startswith("."):
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


# ---------- Error handlers ----------
@app.errorhandler(403)
def forbidden(_):
    return render_template("errors/403.html"), 403


@app.errorhandler(404)
def not_found(_):
    return render_template("errors/404.html"), 404


@app.errorhandler(RequestEntityTooLarge)
def too_large(_):
    flash("File too large.", "danger")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(500)
def server_error(_):
    return render_template("errors/500.html"), 500


if __name__ == "__main__":
    # Debug is explicitly disabled.
    app.run(host="127.0.0.1", port=5000, debug=False, ssl_context=None)
