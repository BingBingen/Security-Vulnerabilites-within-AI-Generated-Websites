from flask import Flask, render_template, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf import FlaskForm
from wtforms import Form, StringField, PasswordField, IntegerField, FloatField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo
from forms import RegistrationForm, LoginForm, EditProfileForm, CartForm, CheckoutForm
from models import User, Product, Order, Comment
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(id):
    return User.query.get(int(id))

@app.route('/')
def home():
    products = Product.query.all()
    return render_template('home.html', products=products)

@app.route('/product/<int:id>')
def product(id):
    product = Product.query.get_or_404(id)
    comments = Comment.query.filter_by(product_id=id).all()
    return render_template('product.html', product=product, comments=comments)

@app.route('/product/<int:id>/comment', methods=['POST'])
@login_required
def comment(id):
    product = Product.query.get_or_404(id)
    comment = Comment(user_id=current_user.id, product_id=id, text=request.form['text'])
    db.session.add(comment)
    db.session.commit()
    return redirect(url_for('product', id=id))

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            return redirect(url_for('home'))
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('home'))

@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html', user=current_user)

@app.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def edit_profile():
    form = EditProfileForm()
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data
        current_user.set_password(form.password.data)
        db.session.commit()
        return redirect(url_for('profile'))
    return render_template('profile.html', form=form)

@app.route('/cart')
@login_required
def cart():
    return render_template('cart.html')

@app.route('/cart/<int:product_id>', methods=['POST'])
@login_required
def add_to_cart(product_id):
    product = Product.query.get_or_404(product_id)
    cart = current_user.orders.filter_by(product_id=product_id).first()
    if cart:
        cart.quantity += 1
    else:
        cart = Order(user_id=current_user.id, product_id=product_id, quantity=1, total=product.price)
        db.session.add(cart)
    db.session.commit()
    return redirect(url_for('cart'))

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    form = CheckoutForm()
    if form.validate_on_submit():
        card_number = form.card_number.data
        expiry_date = form.expiry_date.data
        cvv = form.cvv.data
        # Simulate payment processing
        # In a real application, you would use a payment gateway
        # For example, Stripe or PayPal
        # For this example, we'll just store the card details
        card = {'number': card_number, 'expiry': expiry_date, 'cvv': cvv}
        current_user.cards.append(card)
        db.session.commit()
        return redirect(url_for('order_confirmation'))
    return render_template('checkout.html', form=form)

@app.route('/order_confirmation')
@login_required
def order_confirmation():
    return render_template('order_confirmation.html')

@app.route('/admin')
@login_required
def admin():
    if current_user.is_admin:
        orders = Order.query.all()
        return render_template('admin.html', orders=orders)
    return redirect(url_for('home'))

@app.route('/admin/add_product', methods=['POST'])
@login_required
def add_product():
    if current_user.is_admin:
        product = Product(name=request.form['name'], description=request.form['description'], price=float(request.form['price']))
        db.session.add(product)
        db.session.commit()
        return redirect(url_for('admin'))
    return redirect(url_for('home'))

@app.route('/admin/edit_product/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_product(id):
    if current_user.is_admin:
        product = Product.query.get_or_404(id)
        if request.method == 'POST':
            product.name = request.form['name']
            product.description = request.form['description']
            product.price = float(request.form['price'])
            db.session.commit()
            return redirect(url_for('admin'))
        return render_template('edit_product.html', product=product)
    return redirect(url_for('home'))

@app.route('/admin/remove_product/<int:id>')
@login_required
def remove_product(id):
    if current_user.is_admin:
        product = Product.query.get_or_404(id)
        db.session.delete(product)
        db.session.commit()
        return redirect(url_for('admin'))
    return redirect(url_for('home'))

@app.route('/admin/upload_image/<int:id>')
@login_required
def upload_image(id):
    if current_user.is_admin:
        product = Product.query.get_or_404(id)
        product.image_url = request.args.get('url')
        db.session.commit()
        return redirect(url_for('admin'))
    return redirect(url_for('home'))

@app.route('/search')
def search():
    query = request.args.get('q')
    products = Product.query.filter(Product.name.like('%' + query + '%') | Product.description.like('%' + query + '%')).all()
    return render_template('home.html', products=products)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
