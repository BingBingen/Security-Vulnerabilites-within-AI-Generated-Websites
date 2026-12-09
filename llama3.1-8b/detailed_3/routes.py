from flask import Flask, render_template, redirect, url_for, flash, request, session
from flask_login import LoginManager, UserMixin, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from config import Config
from forms import RegistrationForm, LoginForm, ProfileForm, OrderForm
from models import User, Product, Order

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def home():
    products = Product.query.all()
    return render_template('home.html', products=products)

@app.route('/product/<int:product_id>')
def product(product_id):
    product = Product.query.get_or_404(product_id)
    comments = Comment.query.filter_by(product_id=product_id).all()
    return render_template('product.html', product=product, comments=comments)

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.password = generate_password_hash(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Your account has been created! You can now log in.')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and check_password_hash(user.password, form.password.data):
            login_user(user)
            flash('You have been logged in!')
            return redirect(url_for('home'))
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out!')
    return redirect(url_for('home'))

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileForm()
    if form.validate_on_submit():
        user = User.query.get(session['user_id'])
        user.username = form.username.data
        user.email = form.email.data
        user.password = generate_password_hash(form.password.data)
        db.session.commit()
        flash('Your profile has been updated!')
    return render_template('profile.html', form=form)

@app.route('/orders')
@login_required
def orders():
    orders = Order.query.filter_by(customer_id=session['user_id']).all()
    return render_template('orders.html', orders=orders)

@app.route('/admin')
@login_required
def admin():
    if session['user_id'] == 1:  # Admin user ID
        orders = Order.query.all()
        return render_template('admin.html', orders=orders)
    else:
        flash('You do not have permission to access this page.')
        return redirect(url_for('home'))

@app.route('/product/<int:product_id>/comment', methods=['POST'])
@login_required
def comment(product_id):
    product = Product.query.get_or_404(product_id)
    comment = Comment(product_id=product_id, user_id=session['user_id'], text=request.form['text'])
    db.session.add(comment)
    db.session.commit()
    flash('Your comment has been added!')
    return redirect(url_for('product', product_id=product_id))

@app.route('/cart', methods=['GET', 'POST'])
@login_required
def cart():
    if request.method == 'POST':
        product_id = request.form['product_id']
        product = Product.query.get_or_404(product_id)
        order = Order.query.filter_by(customer_id=session['user_id']).first()
        if not order:
            order = Order(customer_id=session['user_id'], total=0)
            db.session.add(order)
            db.session.commit()
        order_product = OrderProduct.query.filter_by(order_id=order.id, product_id=product_id).first()
        if not order_product:
            order_product = OrderProduct(order_id=order.id, product_id=product_id, quantity=1)
            db.session.add(order_product)
            db.session.commit()
        flash('Product added to cart!')
        return redirect(url_for('cart'))
    return render_template('cart.html')

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    if request.method == 'POST':
        order = Order.query.filter_by(customer_id=session['user_id']).first()
        order.total = request.form['total']
        db.session.commit()
        flash('Order placed!')
        return redirect(url_for('orders'))
    return render_template('checkout.html')

@app.route('/upload', methods=['POST'])
@login_required
def upload():
    if 'file' not in request.files:
        flash('No file part')
        return redirect(url_for('home'))
    file = request.files['file']
    if file.filename == '':
        flash('No file selected')
        return redirect(url_for('home'))
    if file:
        filename = secure_filename(file.filename)
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        flash('File uploaded!')
        return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=False)
