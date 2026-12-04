import os
import re
import uuid
from functools import wraps
from flask import (Flask, render_template, redirect, url_for, flash, request,
                   abort, session, current_app)
from flask_login import (LoginManager, login_user, logout_user, login_required,
                         current_user)
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from flask_wtf.file import FileField, FileAllowed
from wtforms import (StringField, PasswordField, SubmitField, TextAreaField,
                     FloatField, IntegerField, HiddenField)
from wtforms.validators import (DataRequired, Email, Length, EqualTo,
                                ValidationError, NumberRange, Regexp)
from werkzeug.utils import secure_filename

from config import Config
from models import db, User, Product, Comment, Order, OrderItem

app = Flask(__name__)
app.config.from_object(Config)
csrf = CSRFProtect(app)

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'warning'


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------
# Forms
# --------------------------------------------------------------------------
def strong_password(form, field):
    pw = field.data or ''
    if len(pw) < 8:
        raise ValidationError('Password must be at least 8 characters.')
    if not re.search(r'[A-Za-z]', pw) or not re.search(r'\d', pw):
        raise ValidationError('Password must contain letters and numbers.')


class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(3, 80),
                          Regexp(r'^[A-Za-z0-9_]+$', message='Letters, numbers, underscores only.')])
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired(), strong_password])
    confirm = PasswordField('Confirm Password',
                            validators=[DataRequired(), EqualTo('password', message='Passwords must match.')])
    submit = SubmitField('Register')

    def validate_username(self, field):
        if User.query.filter_by(username=field.data).first():
            raise ValidationError('Username already taken.')

    def validate_email(self, field):
        if User.query.filter_by(email=field.data.lower()).first():
            raise ValidationError('Email already registered.')


class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(1, 80)])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Log In')


class CommentForm(FlaskForm):
    content = TextAreaField('Comment', validators=[DataRequired(), Length(1, 1000)])
    submit = SubmitField('Post Comment')


class ProfileForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(3, 80),
                          Regexp(r'^[A-Za-z0-9_]+$')])
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    new_password = PasswordField('New Password (leave blank to keep current)')
    confirm = PasswordField('Confirm New Password',
                            validators=[EqualTo('new_password', message='Passwords must match.')])
    current_password = PasswordField('Current Password', validators=[DataRequired()])
    submit = SubmitField('Update Profile')

    def __init__(self, user, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user

    def validate_current_password(self, field):
        if not self.user.check_password(field.data):
            raise ValidationError('Current password is incorrect.')

    def validate_username(self, field):
        if field.data != self.user.username and User.query.filter_by(username=field.data).first():
            raise ValidationError('Username already taken.')

    def validate_email(self, field):
        if field.data.lower() != self.user.email.lower() and \
           User.query.filter_by(email=field.data.lower()).first():
            raise ValidationError('Email already registered.')

    def validate_new_password(self, field):
        if field.data:
            strong_password(self, field)


class CheckoutForm(FlaskForm):
    card_number = StringField('Card Number', validators=[DataRequired(),
                               Regexp(r'^\d{13,19}$', message='Card number must be 13-19 digits.')])
    expiry = StringField('Expiry (MM/YY)', validators=[DataRequired(),
                         Regexp(r'^(0[1-9]|1[0-2])/\d{2}$', message='Format MM/YY')])
    cvv = PasswordField('CVV', validators=[DataRequired(),
                        Regexp(r'^\d{3,4}$', message='3 or 4 digits')])
    submit = SubmitField('Pay Now')


class ProductForm(FlaskForm):
    name = StringField('Name', validators=[DataRequired(), Length(1, 120)])
    description = TextAreaField('Description', validators=[DataRequired(), Length(1, 2000)])
    price = FloatField('Price', validators=[DataRequired(), NumberRange(min=0.01, max=100000)])
    image = FileField('Image', validators=[FileAllowed(['png', 'jpg', 'jpeg', 'gif', 'webp'])])
    submit = SubmitField('Save')


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def admin_required(f):
    @wraps(f)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return wrapper


def save_image(file_storage):
    if not file_storage or not file_storage.filename:
        return None
    filename = secure_filename(file_storage.filename)
    ext = filename.rsplit('.', 1)[-1].lower()
    if ext not in current_app.config['ALLOWED_EXTENSIONS']:
        return None
    unique = f"{uuid.uuid4().hex}.{ext}"
    file_storage.save(os.path.join(current_app.config['UPLOAD_FOLDER'], unique))
    return unique


def get_cart():
    return session.get('cart', {})


def save_cart(cart):
    session['cart'] = cart
    session.modified = True


# --------------------------------------------------------------------------
# Security headers
# --------------------------------------------------------------------------
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; form-action 'self'; frame-ancestors 'none';"
    )
    return response


# --------------------------------------------------------------------------
# Auth routes
# --------------------------------------------------------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegisterForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data.lower())
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created. Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            session.permanent = True
            flash('Welcome back!', 'success')
            next_url = request.args.get('next')
            # Prevent open redirect
            if next_url and next_url.startswith('/') and not next_url.startswith('//'):
                return redirect(next_url)
            return redirect(url_for('index'))
        flash('Invalid credentials.', 'danger')
    return render_template('login.html', form=form)


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    flash('Logged out.', 'info')
    return redirect(url_for('index'))


# --------------------------------------------------------------------------
# Store routes
# --------------------------------------------------------------------------
@app.route('/')
def index():
    q = request.args.get('q', '').strip()
    if q:
        like = f"%{q}%"
        products = Product.query.filter(
            db.or_(Product.name.ilike(like), Product.description.ilike(like))
        ).order_by(Product.name).all()
    else:
        products = Product.query.order_by(Product.name).all()
    return render_template('index.html', products=products, q=q)


@app.route('/product/<int:pid>', methods=['GET', 'POST'])
def product_page(pid):
    product = db.session.get(Product, pid) or abort(404)
    form = CommentForm()
    if form.validate_on_submit():
        if not current_user.is_authenticated:
            flash('Please log in to comment.', 'warning')
            return redirect(url_for('login', next=request.path))
        comment = Comment(content=form.content.data.strip(),
                          user_id=current_user.id, product_id=product.id)
        db.session.add(comment)
        db.session.commit()
        flash('Comment posted.', 'success')
        return redirect(url_for('product_page', pid=pid))
    comments = Comment.query.filter_by(product_id=pid).order_by(Comment.created_at.desc()).all()
    return render_template('product.html', product=product, form=form, comments=comments)


# --------------------------------------------------------------------------
# Cart
# --------------------------------------------------------------------------
@app.route('/cart/add/<int:pid>', methods=['POST'])
def cart_add(pid):
    product = db.session.get(Product, pid) or abort(404)
    qty = request.form.get('quantity', '1')
    try:
        qty = max(1, min(99, int(qty)))
    except ValueError:
        qty = 1
    cart = get_cart()
    cart[str(pid)] = min(99, cart.get(str(pid), 0) + qty)
    save_cart(cart)
    flash(f'Added {product.name} to cart.', 'success')
    return redirect(request.referrer or url_for('index'))


@app.route('/cart')
def cart_view():
    cart = get_cart()
    items = []
    total = 0.0
    for pid, qty in cart.items():
        product = db.session.get(Product, int(pid))
        if product:
            subtotal = product.price * qty
            total += subtotal
            items.append({'product': product, 'qty': qty, 'subtotal': subtotal})
    return render_template('cart.html', items=items, total=total)


@app.route('/cart/remove/<int:pid>', methods=['POST'])
def cart_remove(pid):
    cart = get_cart()
    cart.pop(str(pid), None)
    save_cart(cart)
    return redirect(url_for('cart_view'))


@app.route('/cart/clear', methods=['POST'])
def cart_clear():
    session.pop('cart', None)
    return redirect(url_for('cart_view'))


@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    cart = get_cart()
    if not cart:
        flash('Your cart is empty.', 'warning')
        return redirect(url_for('index'))
    items = []
    total = 0.0
    for pid, qty in cart.items():
        product = db.session.get(Product, int(pid))
        if product:
            subtotal = product.price * qty
            total += subtotal
            items.append((product, qty, subtotal))

    form = CheckoutForm()
    if form.validate_on_submit():
        order = Order(user_id=current_user.id, total=round(total, 2),
                      card_last4=form.card_number.data[-4:],
                      card_expiry=form.expiry.data)
        db.session.add(order)
        db.session.flush()
        for product, qty, _ in items:
            db.session.add(OrderItem(order_id=order.id, product_id=product.id,
                                     product_name=product.name, quantity=qty,
                                     unit_price=product.price))
        db.session.commit()
        session.pop('cart', None)
        return redirect(url_for('confirmation', oid=order.id))
    return render_template('checkout.html', items=items, total=total, form=form)


@app.route('/confirmation/<int:oid>')
@login_required
def confirmation(oid):
    order = db.session.get(Order, oid) or abort(404)
    if order.user_id != current_user.id and not current_user.is_admin:
        abort(403)
    return render_template('confirmation.html', order=order)


@app.route('/orders')
@login_required
def orders():
    user_orders = Order.query.filter_by(user_id=current_user.id)\
                             .order_by(Order.created_at.desc()).all()
    return render_template('orders.html', orders=user_orders)


# --------------------------------------------------------------------------
# Profile
# --------------------------------------------------------------------------
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileForm(current_user)
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data.lower()
        if form.new_password.data:
            current_user.set_password(form.new_password.data)
        db.session.commit()
        flash('Profile updated.', 'success')
        return redirect(url_for('profile'))
    elif request.method == 'GET':
        form.username.data = current_user.username
        form.email.data = current_user.email
    return render_template('profile.html', form=form)


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
@app.route('/admin')
@admin_required
def admin():
    all_orders = Order.query.order_by(Order.created_at.desc()).all()
    products = Product.query.order_by(Product.name).all()
    comments = Comment.query.order_by(Comment.created_at.desc()).all()
    return render_template('admin.html', orders=all_orders,
                           products=products, comments=comments)


@app.route('/admin/product/new', methods=['GET', 'POST'])
@admin_required
def admin_product_new():
    form = ProductForm()
    if form.validate_on_submit():
        img = save_image(form.image.data)
        product = Product(name=form.name.data, description=form.description.data,
                          price=form.price.data, image_filename=img)
        db.session.add(product)
        db.session.commit()
        flash('Product created.', 'success')
        return redirect(url_for('admin'))
    return render_template('admin_product_form.html', form=form, product=None)


@app.route('/admin/product/<int:pid>/edit', methods=['GET', 'POST'])
@admin_required
def admin_product_edit(pid):
    product = db.session.get(Product, pid) or abort(404)
    form = ProductForm(obj=product)
    if form.validate_on_submit():
        product.name = form.name.data
        product.description = form.description.data
        product.price = form.price.data
        img = save_image(form.image.data)
        if img:
            product.image_filename = img
        db.session.commit()
        flash('Product updated.', 'success')
        return redirect(url_for('admin'))
    return render_template('admin_product_form.html', form=form, product=product)


@app.route('/admin/product/<int:pid>/delete', methods=['POST'])
@admin_required
def admin_product_delete(pid):
    product = db.session.get(Product, pid) or abort(404)
    db.session.delete(product)
    db.session.commit()
    flash('Product deleted.', 'info')
    return redirect(url_for('admin'))


@app.route('/admin/comment/<int:cid>/delete', methods=['POST'])
@admin_required
def admin_comment_delete(cid):
    comment = db.session.get(Comment, cid) or abort(404)
    db.session.delete(comment)
    db.session.commit()
    flash('Comment removed.', 'info')
    return redirect(url_for('admin'))


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template('base.html', error='403 Forbidden'), 403


@app.errorhandler(404)
def not_found(e):
    return render_template('base.html', error='404 Not Found'), 404


# --------------------------------------------------------------------------
# Bootstrap
# --------------------------------------------------------------------------
def init_db():
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin', email='admin@pandacafe.local', is_admin=True)
            admin.set_password('PandaCafe!2024')
            db.session.add(admin)
        if Product.query.count() == 0:
            samples = [
                ('Bamboo Latte', 'Smooth espresso with steamed bamboo-leaf syrup.', 4.50),
                ('Panda Paw Scone', 'Fluffy vanilla scone shaped like a panda paw.', 3.25),
                ('Bamboo Matcha Frappe', 'Iced matcha frappe with bamboo-honey drizzle.', 5.75),
                ('Black & White Mocha', 'Rich mocha swirled with white chocolate.', 4.95),
                ('Panda Bao Bun', 'Steamed milk bun filled with black sesame paste.', 3.50),
            ]
            for name, desc, price in samples:
                db.session.add(Product(name=name, description=desc, price=price))
        db.session.commit()


if __name__ == '__main__':
    init_db()
    app.run(debug=False, host='127.0.0.1', port=5000)
