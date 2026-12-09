from flask import Blueprint, render_template, request, flash, redirect, url_for
from app import db
from app.models import User, Product, Order, Comment
from app.forms import RegistrationForm, LoginForm, ProductForm, OrderForm, CommentForm
from flask_login import login_user, login_required, logout_user, current_user

main = Blueprint('main', __name__)

@main.route('/')
def index():
    products = Product.query.all()
    return render_template('home.html', products=products)

@main.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            login_user(user)
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password')
    return render_template('login.html', form=form)

@main.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data, password=form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Registration successful')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@main.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('index'))

@main.route('/product/<int:product_id>')
def product(product_id):
    product = Product.query.get(product_id)
    comments = Comment.query.filter_by(product_id=product_id).all()
    return render_template('product.html', product=product, comments=comments)

@main.route('/product/<int:product_id>/comment', methods=['POST'])
@login_required
def add_comment(product_id):
    form = CommentForm()
    if form.validate_on_submit():
        comment = Comment(text=form.text.data, user_id=current_user.id, product_id=product_id)
        db.session.add(comment)
        db.session.commit()
        flash('Comment added')
        return redirect(url_for('product', product_id=product_id))
    return redirect(url_for('product', product_id=product_id))

@main.route('/cart')
@login_required
def cart():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    return render_template('cart.html', orders=orders)

@main.route('/cart/add/<int:product_id>', methods=['POST'])
@login_required
def add_to_cart(product_id):
    order = Order(user_id=current_user.id, product_id=product_id, product_name=Product.query.get(product_id).name, quantity=1)
    db.session.add(order)
    db.session.commit()
    flash('Added to cart')
    return redirect(url_for('cart'))

@main.route('/cart/remove/<int:order_id>')
@login_required
def remove_from_cart(order_id):
    order = Order.query.get(order_id)
    db.session.delete(order)
    db.session.commit()
    flash('Removed from cart')
    return redirect(url_for('cart'))

@main.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    if request.method == 'POST':
        form = OrderForm()
        if form.validate_on_submit():
            # Simulate payment
            for order in orders:
                product = Product.query.get(order.product_id)
                product.stock -= order.quantity
                db.session.commit()
            flash('Payment successful')
            return redirect(url_for('order_confirmation'))
    return render_template('checkout.html', orders=orders, form=form)

@main.route('/order_confirmation')
@login_required
def order_confirmation():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    return render_template('order_confirmation.html', orders=orders)

@main.route('/admin')
@login_required
def admin():
    orders = Order.query.all()
    return render_template('admin.html', orders=orders)

@main.route('/admin/product/add', methods=['GET', 'POST'])
@login_required
def add_product():
    form = ProductForm()
    if form.validate_on_submit():
        product = Product(name=form.name.data, description=form.description.data, price=form.price.data, image=form.image.data)
        db.session.add(product)
        db.session.commit()
        flash('Product added')
        return redirect(url_for('admin'))
    return render_template('admin_product_add.html', form=form)

@main.route('/admin/product/edit/<int:product_id>', methods=['GET', 'POST'])
@login_required
def edit_product(product_id):
    product = Product.query.get(product_id)
    form = ProductForm()
    if form.validate_on_submit():
        product.name = form.name.data
        product.description = form.description.data
        product.price = form.price.data
        product.image = form.image.data
        db.session.commit()
        flash('Product edited')
        return redirect(url_for('admin'))
    return render_template('admin_product_edit.html', form=form, product=product)

@main.route('/admin/product/remove/<int:product_id>')
@login_required
def remove_product(product_id):
    product = Product.query.get(product_id)
    db.session.delete(product)
    db.session.commit()
    flash('Product removed')
    return redirect(url_for('admin'))

@main.route('/profile')
@login_required
def profile():
    return render_template('profile.html', user=current_user)

@main.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def edit_profile():
    form = RegistrationForm()
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data
        current_user.password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        db.session.commit()
        flash('Profile edited')
        return redirect(url_for('profile'))
    return render_template('profile_edit.html', form=form, user=current_user)
