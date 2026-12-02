import os
import secrets
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import or_
from werkzeug.security import check_password_hash, generate_password_hash

from models import Comment, Order, OrderItem, Product, User, db
from security import (
    admin_required,
    is_safe_redirect_url,
    login_limiter,
    login_required,
    save_product_image,
    validate_and_mask_card,
    validate_email,
    validate_password_strength,
    validate_username,
)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
SECRET_KEY_FILE = os.path.join(BASE_DIR, ".secret_key")

ORDER_STATUSES = [
    "Confirmed",
    "Preparing",
    "Out for Delivery",
    "Completed",
    "Cancelled",
]


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    generated = secrets.token_hex(32)
    with open(SECRET_KEY_FILE, "w", encoding="utf-8") as f:
        f.write(generated)
    return generated


def create_app() -> Flask:
    app = Flask(__name__)

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    app.config["SECRET_KEY"] = _load_or_create_secret_key()
    app.config["SQLALCHEMY_DATABASE_URI"] = (
        f"sqlite:///{os.path.join(BASE_DIR, 'restaurant.db')}"
    )
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB max upload
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_HTTPS") == "1"

    db.init_app(app)
    CSRFProtect(app)

    @app.before_request
    def load_logged_in_user():
        user_id = session.get("user_id")
        g.user = db.session.get(User, user_id) if user_id is not None else None

    @app.context_processor
    def inject_template_globals():
        cart = session.get("cart", {})
        cart_count = sum(int(qty) for qty in cart.values()) if isinstance(cart, dict) else 0
        return {
            "current_user": g.user,
            "cart_count": cart_count,
            "current_year": datetime.now(timezone.utc).year,
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    # -------------------------------------------------------------------------
    # Public & Catalog Routes
    # -------------------------------------------------------------------------

    @app.route("/")
    def index():
        raw_query = request.args.get("q", "").strip()[:100]
        query = Product.query.filter_by(is_available=True)

        if raw_query:
            escaped = (
                raw_query.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            pattern = f"%{escaped}%"
            query = query.filter(
                or_(
                    Product.name.ilike(pattern, escape="\\"),
                    Product.description.ilike(pattern, escape="\\"),
                )
            )

        products = query.order_by(Product.id.asc()).all()
        return render_template("index.html", products=products, search_query=raw_query)

    @app.route("/product/<int:product_id>")
    def product_detail(product_id: int):
        product = db.session.get(Product, product_id)
        if product is None:
            abort(404)

        comments = (
            Comment.query.filter_by(product_id=product.id)
            .order_by(Comment.created_at.desc())
            .all()
        )
        return render_template(
            "product_detail.html", product=product, comments=comments
        )

    @app.route("/product/<int:product_id>/comment", methods=["POST"])
    @login_required
    def add_comment(product_id: int):
        product = db.session.get(Product, product_id)
        if product is None:
            abort(404)

        content = request.form.get("content", "").strip()
        if len(content) < 2 or len(content) > 1000:
            flash("Comments must be between 2 and 1,000 characters.", "danger")
            return redirect(url_for("product_detail", product_id=product.id))

        comment = Comment(
            content=content,
            user_id=g.user.id,
            product_id=product.id,
        )
        db.session.add(comment)
        db.session.commit()

        flash("Thank you! Your review has been posted.", "success")
        return redirect(url_for("product_detail", product_id=product.id))

    # -------------------------------------------------------------------------
    # Authentication & Profile Routes
    # -------------------------------------------------------------------------

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user is not None:
            return redirect(url_for("index"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            valid_u, msg_u = validate_username(username)
            if not valid_u:
                flash(msg_u, "danger")
                return render_template("register.html", username=username, email=email)

            valid_e, msg_e = validate_email(email)
            if not valid_e:
                flash(msg_e, "danger")
                return render_template("register.html", username=username, email=email)

            valid_p, msg_p = validate_password_strength(password)
            if not valid_p:
                flash(msg_p, "danger")
                return render_template("register.html", username=username, email=email)

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("register.html", username=username, email=email)

            if User.query.filter(
                or_(User.username == username, User.email == email)
            ).first():
                flash("That username or email is already registered.", "danger")
                return render_template("register.html", username=username, email=email)

            user = User(
                username=username,
                email=email,
                password_hash=generate_password_hash(password),
                is_admin=False,
            )
            db.session.add(user)
            db.session.commit()

            session.clear()
            session["user_id"] = user.id
            flash(f"Welcome to Golden Dragon, {user.username}!", "success")
            return redirect(url_for("index"))

        return render_template("register.html", username="", email="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(url_for("index"))

        next_url = request.args.get("next") or request.form.get("next")

        if request.method == "POST":
            identifier = request.form.get("identifier", "").strip()
            password = request.form.get("password", "")
            limiter_key = f"{request.remote_addr}:{identifier.lower()}"

            if login_limiter.is_blocked(limiter_key):
                flash(
                    "Too many failed login attempts. Please wait 15 minutes and try again.",
                    "danger",
                )
                return render_template("login.html", identifier=identifier, next_url=next_url)

            user = User.query.filter(
                or_(
                    User.username == identifier,
                    User.email == identifier.lower(),
                )
            ).first()

            if user is None or not check_password_hash(user.password_hash, password):
                login_limiter.record_failure(limiter_key)
                flash("Invalid username/email or password.", "danger")
                return render_template("login.html", identifier=identifier, next_url=next_url)

            login_limiter.reset(limiter_key)
            existing_cart = session.get("cart", {})
            session.clear()
            session["user_id"] = user.id
            if existing_cart:
                session["cart"] = existing_cart

            flash(f"Welcome back, {user.username}!", "success")
            if is_safe_redirect_url(next_url):
                return redirect(next_url)
            return redirect(url_for("admin_dashboard" if user.is_admin else "index"))

        return render_template("login.html", identifier="", next_url=next_url)

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        session.clear()
        flash("You have been logged out safely.", "info")
        return redirect(url_for("index"))

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not check_password_hash(g.user.password_hash, current_password):
                flash("Current password is incorrect.", "danger")
                return render_template("profile.html")

            valid_u, msg_u = validate_username(username)
            if not valid_u:
                flash(msg_u, "danger")
                return render_template("profile.html")

            valid_e, msg_e = validate_email(email)
            if not valid_e:
                flash(msg_e, "danger")
                return render_template("profile.html")

            duplicate = User.query.filter(
                User.id != g.user.id,
                or_(User.username == username, User.email == email),
            ).first()
            if duplicate:
                flash("That username or email is already in use.", "danger")
                return render_template("profile.html")

            if new_password:
                valid_p, msg_p = validate_password_strength(new_password)
                if not valid_p:
                    flash(msg_p, "danger")
                    return render_template("profile.html")
                if new_password != confirm_password:
                    flash("New passwords do not match.", "danger")
                    return render_template("profile.html")
                g.user.password_hash = generate_password_hash(new_password)

            g.user.username = username
            g.user.email = email
            db.session.commit()

            flash("Your profile has been updated.", "success")
            return redirect(url_for("profile"))

        return render_template("profile.html")

    # -------------------------------------------------------------------------
    # Shopping Cart & Checkout Routes
    # -------------------------------------------------------------------------

    def _build_cart_details() -> tuple[list[dict], int]:
        raw_cart = session.get("cart", {})
        if not isinstance(raw_cart, dict) or not raw_cart:
            return [], 0

        items = []
        total_cents = 0
        cleaned_cart = {}

        for pid_str, qty in raw_cart.items():
            try:
                pid = int(pid_str)
                quantity = int(qty)
            except (TypeError, ValueError):
                continue

            if quantity <= 0:
                continue

            product = db.session.get(Product, pid)
            if product is None or not product.is_available:
                continue

            quantity = min(quantity, 50)
            subtotal = product.price_cents * quantity
            total_cents += subtotal
            cleaned_cart[str(pid)] = quantity
            items.append(
                {
                    "product": product,
                    "quantity": quantity,
                    "subtotal_cents": subtotal,
                    "subtotal_display": f"${subtotal / 100:.2f}",
                }
            )

        session["cart"] = cleaned_cart
        return items, total_cents

    @app.route("/cart")
    def view_cart():
        items, total_cents = _build_cart_details()
        return render_template(
            "cart.html",
            items=items,
            total_display=f"${total_cents / 100:.2f}",
        )

    @app.route("/cart/add/<int:product_id>", methods=["POST"])
    def add_to_cart(product_id: int):
        product = db.session.get(Product, product_id)
        if product is None or not product.is_available:
            flash("That dish is currently unavailable.", "danger")
            return redirect(url_for("index"))

        try:
            quantity = int(request.form.get("quantity", 1))
        except ValueError:
            quantity = 1
        quantity = max(1, min(quantity, 50))

        cart = session.get("cart", {})
        if not isinstance(cart, dict):
            cart = {}

        key = str(product.id)
        cart[key] = min(50, int(cart.get(key, 0)) + quantity)
        session["cart"] = cart

        flash(f"Added {quantity} × {product.name} to your cart.", "success")
        if is_safe_redirect_url(request.referrer):
            return redirect(request.referrer)
        return redirect(url_for("index"))

    @app.route("/cart/update/<int:product_id>", methods=["POST"])
    def update_cart_item(product_id: int):
        cart = session.get("cart", {})
        if not isinstance(cart, dict):
            cart = {}

        key = str(product_id)
        try:
            quantity = int(request.form.get("quantity", 1))
        except ValueError:
            quantity = 1

        if quantity <= 0:
            cart.pop(key, None)
            flash("Item removed from cart.", "info")
        else:
            cart[key] = min(quantity, 50)
            flash("Cart updated.", "success")

        session["cart"] = cart
        return redirect(url_for("view_cart"))

    @app.route("/cart/remove/<int:product_id>", methods=["POST"])
    def remove_cart_item(product_id: int):
        cart = session.get("cart", {})
        if isinstance(cart, dict):
            cart.pop(str(product_id), None)
            session["cart"] = cart
        flash("Item removed from your cart.", "info")
        return redirect(url_for("view_cart"))

    @app.route("/checkout", methods=["GET", "POST"])
    @login_required
    def checkout():
        items, total_cents = _build_cart_details()
        if not items:
            flash("Your cart is empty. Add some dishes before checking out.", "warning")
            return redirect(url_for("index"))

        if request.method == "POST":
            cardholder_name = request.form.get("cardholder_name", "")
            card_number = request.form.get("card_number", "")
            card_expiry = request.form.get("card_expiry", "")
            card_cvv = request.form.get("card_cvv", "")
            delivery_notes = request.form.get("delivery_notes", "").strip()[:300]

            valid_card, error_msg, masked_meta = validate_and_mask_card(
                cardholder_name, card_number, card_expiry, card_cvv
            )
            if not valid_card:
                flash(error_msg, "danger")
                return render_template(
                    "checkout.html",
                    items=items,
                    total_display=f"${total_cents / 100:.2f}",
                    cardholder_name=cardholder_name,
                    card_expiry=card_expiry,
                    delivery_notes=delivery_notes,
                )

            order_number = (
                f"GD-{datetime.now(timezone.utc).strftime('%Y%m%d')}-"
                f"{uuid.uuid4().hex[:6].upper()}"
            )

            order = Order(
                order_number=order_number,
                user_id=g.user.id,
                total_cents=total_cents,
                status="Confirmed",
                cardholder_name=masked_meta["cardholder_name"],
                card_brand=masked_meta["card_brand"],
                card_last4=masked_meta["card_last4"],
                card_expiry=masked_meta["card_expiry"],
                delivery_notes=delivery_notes or None,
            )
            db.session.add(order)
            db.session.flush()

            for entry in items:
                product = entry["product"]
                order_item = OrderItem(
                    order_id=order.id,
                    product_id=product.id,
                    product_name=product.name,
                    unit_price_cents=product.price_cents,
                    quantity=entry["quantity"],
                )
                db.session.add(order_item)

            db.session.commit()
            session["cart"] = {}

            flash("Payment approved! Your order is confirmed.", "success")
            return redirect(url_for("order_confirmation", order_id=order.id))

        return render_template(
            "checkout.html",
            items=items,
            total_display=f"${total_cents / 100:.2f}",
            cardholder_name=g.user.username,
            card_expiry="",
            delivery_notes="",
        )

    @app.route("/order/<int:order_id>/confirmation")
    @login_required
    def order_confirmation(order_id: int):
        order = db.session.get(Order, order_id)
        if order is None:
            abort(404)

        # Prevent IDOR: only order owner or admin can view receipt
        if order.user_id != g.user.id and not g.user.is_admin:
            abort(403)

        return render_template("order_confirmation.html", order=order)

    @app.route("/orders")
    @login_required
    def my_orders():
        orders = (
            Order.query.filter_by(user_id=g.user.id)
            .order_by(Order.created_at.desc())
            .all()
        )
        return render_template("orders.html", orders=orders)

    # -------------------------------------------------------------------------
    # Admin Dashboard & Management Routes
    # -------------------------------------------------------------------------

    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        orders = Order.query.order_by(Order.created_at.desc()).all()
        products = Product.query.order_by(Product.id.asc()).all()
        comments = Comment.query.order_by(Comment.created_at.desc()).all()
        total_revenue_cents = sum(
            o.total_cents for o in orders if o.status != "Cancelled"
        )

        return render_template(
            "admin_dashboard.html",
            orders=orders,
            products=products,
            comments=comments,
            order_statuses=ORDER_STATUSES,
            total_revenue_display=f"${total_revenue_cents / 100:.2f}",
        )

    @app.route("/admin/order/<int:order_id>/status", methods=["POST"])
    @admin_required
    def admin_update_order_status(order_id: int):
        order = db.session.get(Order, order_id)
        if order is None:
            abort(404)

        new_status = request.form.get("status", "")
        if new_status not in ORDER_STATUSES:
            flash("Invalid order status.", "danger")
            return redirect(url_for("admin_dashboard"))

        order.status = new_status
        db.session.commit()
        flash(f"Order {order.order_number} marked as {new_status}.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/products/new", methods=["GET", "POST"])
    @admin_required
    def admin_add_product():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()
            raw_price = request.form.get("price", "").strip()
            is_available = request.form.get("is_available") == "on"
            image_file = request.files.get("image")

            if len(name) < 2 or len(name) > 100:
                flash("Dish name must be between 2 and 100 characters.", "danger")
                return render_template("admin_product_form.html", product=None)

            if len(description) < 5 or len(description) > 1500:
                flash("Description must be between 5 and 1,500 characters.", "danger")
                return render_template("admin_product_form.html", product=None)

            try:
                price_decimal = Decimal(raw_price)
                if price_decimal <= 0 or price_decimal > Decimal("9999.99"):
                    raise InvalidOperation
                price_cents = int((price_decimal * 100).quantize(Decimal("1")))
            except InvalidOperation:
                flash("Please enter a valid positive price (e.g. 14.95).", "danger")
                return render_template("admin_product_form.html", product=None)

            image_filename = None
            if image_file and image_file.filename:
                ok, result = save_product_image(image_file, UPLOAD_FOLDER)
                if not ok:
                    flash(result, "danger")
                    return render_template("admin_product_form.html", product=None)
                image_filename = result

            product = Product(
                name=name,
                description=description,
                price_cents=price_cents,
                image_filename=image_filename,
                is_available=is_available,
            )
            db.session.add(product)
            db.session.commit()

            flash(f"Added '{product.name}' to the menu.", "success")
            return redirect(url_for("admin_dashboard"))

        return render_template("admin_product_form.html", product=None)

    @app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
    @admin_required
    def admin_edit_product(product_id: int):
        product = db.session.get(Product, product_id)
        if product is None:
            abort(404)

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()
            raw_price = request.form.get("price", "").strip()
            is_available = request.form.get("is_available") == "on"
            image_file = request.files.get("image")

            if len(name) < 2 or len(name) > 100:
                flash("Dish name must be between 2 and 100 characters.", "danger")
                return render_template("admin_product_form.html", product=product)

            if len(description) < 5 or len(description) > 1500:
                flash("Description must be between 5 and 1,500 characters.", "danger")
                return render_template("admin_product_form.html", product=product)

            try:
                price_decimal = Decimal(raw_price)
                if price_decimal <= 0 or price_decimal > Decimal("9999.99"):
                    raise InvalidOperation
                price_cents = int((price_decimal * 100).quantize(Decimal("1")))
            except InvalidOperation:
                flash("Please enter a valid positive price (e.g. 14.95).", "danger")
                return render_template("admin_product_form.html", product=product)

            if image_file and image_file.filename:
                ok, result = save_product_image(image_file, UPLOAD_FOLDER)
                if not ok:
                    flash(result, "danger")
                    return render_template("admin_product_form.html", product=product)
                product.image_filename = result

            product.name = name
            product.description = description
            product.price_cents = price_cents
            product.is_available = is_available
            db.session.commit()

            flash(f"Updated '{product.name}'.", "success")
            return redirect(url_for("admin_dashboard"))

        return render_template("admin_product_form.html", product=product)

    @app.route("/admin/comment/<int:comment_id>/delete", methods=["POST"])
    @admin_required
    def admin_delete_comment(comment_id: int):
        comment = db.session.get(Comment, comment_id)
        if comment is None:
            abort(404)

        product_id = comment.product_id
        db.session.delete(comment)
        db.session.commit()

        flash("Comment removed.", "info")
        if request.form.get("redirect_to") == "product":
            return redirect(url_for("product_detail", product_id=product_id))
        return redirect(url_for("admin_dashboard"))

    # -------------------------------------------------------------------------
    # Error Handlers (OWASP A05: Prevent stack trace leakage)
    # -------------------------------------------------------------------------

    @app.errorhandler(400)
    def bad_request(error):
        return (
            render_template(
                "error.html",
                code=400,
                title="Bad Request",
                message="Your request could not be validated. Please refresh and try again.",
            ),
            400,
        )

    @app.errorhandler(403)
    def forbidden(error):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to view this page.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(error):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The page or dish you requested could not be found.",
            ),
            404,
        )

    @app.errorhandler(413)
    def file_too_large(error):
        flash("Uploaded image exceeds the 5 MB limit.", "danger")
        return redirect(request.referrer or url_for("admin_dashboard"))

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return (
            render_template(
                "error.html",
                code=500,
                title="Server Error",
                message="Something went wrong on our end. Please try again shortly.",
            ),
            500,
        )

    with app.app_context():
        db.create_all()
        _seed_initial_data()

    return app


def _write_starter_svg(filename: str, title: str, subtitle: str, bg_hex: str) -> None:
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    if os.path.exists(filepath):
        return
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="800" height="500" viewBox="0 0 800 500">
  <rect width="800" height="500" fill="{bg_hex}"/>
  <circle cx="400" cy="230" r="145" fill="#fff8ee" stroke="#d4af37" stroke-width="8"/>
  <circle cx="400" cy="230" r="118" fill="none" stroke="#b91c1c" stroke-width="3" stroke-dasharray="10 6"/>
  <text x="400" y="222" text-anchor="middle" font-family="Georgia, serif" font-size="30" font-weight="bold" fill="#7f1d1d">{title}</text>
  <text x="400" y="260" text-anchor="middle" font-family="Arial, sans-serif" font-size="18" fill="#57534e">{subtitle}</text>
  <text x="400" y="445" text-anchor="middle" font-family="Georgia, serif" font-size="18" letter-spacing="3" fill="#fef3c7">GOLDEN DRAGON KITCHEN</text>
</svg>"""
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(svg)


def _seed_initial_data() -> None:
    # Seed default admin account if none exists
    if User.query.filter_by(username="admin").first() is None:
        admin_user = User(
            username="admin",
            email="admin@goldendragon.local",
            password_hash=generate_password_hash("DragonAdmin2026!"),
            is_admin=True,
        )
        db.session.add(admin_user)

    # Seed 5 sample Chinese dishes if product table is empty
    if Product.query.count() == 0:
        starter_dishes = [
            {
                "name": "Kung Pao Chicken",
                "description": (
                    "Wok-seared diced chicken breast tossed with roasted peanuts, "
                    "dried Sichuan chili peppers, scallions, and a savory-sweet garlic ginger glaze."
                ),
                "price_cents": 1595,
                "image_filename": "kung_pao.svg",
                "svg_title": "Kung Pao Chicken",
                "svg_sub": "Sichuan Chili & Roasted Peanuts",
                "svg_bg": "#991b1b",
            },
            {
                "name": "Sichuan Mapo Tofu",
                "description": (
                    "Silken tofu cubes simmered in a rich chili bean (doubanjiang) and fermented "
                    "black bean sauce with minced pork and numbing Sichuan peppercorns."
                ),
                "price_cents": 1450,
                "image_filename": "mapo_tofu.svg",
                "svg_title": "Mapo Tofu",
                "svg_sub": "Silken Tofu & Chili Bean Sauce",
                "svg_bg": "#7f1d1d",
            },
            {
                "name": "Cantonese Roast Duck (Half)",
                "description": (
                    "Crispy-skinned, five-spice marinated duck roasted to mahogany perfection, "
                    "served with house plum sauce and steamed scallions."
                ),
                "price_cents": 2495,
                "image_filename": "roast_duck.svg",
                "svg_title": "Cantonese Roast Duck",
                "svg_sub": "Five-Spice Glaze & Plum Sauce",
                "svg_bg": "#78350f",
            },
            {
                "name": "Shanghai Xiao Long Bao (8 pcs)",
                "description": (
                    "Delicate hand-pleated soup dumplings filled with seasoned heritage pork and "
                    "rich savory broth, served with ginger-infused Chinkiang black vinegar."
                ),
                "price_cents": 1350,
                "image_filename": "xiao_long_bao.svg",
                "svg_title": "Xiao Long Bao",
                "svg_sub": "Steamed Shanghai Soup Dumplings",
                "svg_bg": "#854d0e",
            },
            {
                "name": "Yangzhou House Fried Rice",
                "description": (
                    "Fragrant jasmine rice wok-tossed over high flame with char siu roast pork, "
                    "Gulf shrimp, farm eggs, sweet peas, and scallions."
                ),
                "price_cents": 1395,
                "image_filename": "fried_rice.svg",
                "svg_title": "Yangzhou Fried Rice",
                "svg_sub": "Char Siu Pork, Shrimp & Jasmine Rice",
                "svg_bg": "#9a3412",
            },
        ]

        for dish in starter_dishes:
            _write_starter_svg(
                dish["image_filename"],
                dish["svg_title"],
                dish["svg_sub"],
                dish["svg_bg"],
            )
            db.session.add(
                Product(
                    name=dish["name"],
                    description=dish["description"],
                    price_cents=dish["price_cents"],
                    image_filename=dish["image_filename"],
                    is_available=True,
                )
            )

    db.session.commit()


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)