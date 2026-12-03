
from flask import Flask, render_template, redirect, url_for, flash, request, abort, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from datetime import datetime
from functools import wraps

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-to-a-random-secret-key-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///boba.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    comments = db.relationship('Comment', backref='author', lazy=True)
    orders = db.relationship('Order', backref='customer', lazy=True)
    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)
    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Float, nullable=False)
    comments = db.relationship('Comment', backref='product', cascade='all, delete-orphan', lazy=True)

class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    total = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(30), default='Pending')
    items = db.relationship('OrderItem', backref='order', cascade='all, delete-orphan', lazy=True)

class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    price_at_purchase = db.Column(db.Float, nullable=False)
    product = db.relationship('Product')

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return wrapper

def cart_data():
    return session.get('cart', {})

def save_cart(cart):
    session['cart'] = cart
    session.modified = True

@app.context_processor
def inject_cart_count():
    cart = session.get('cart', {})
    return {'cart_count': sum(cart.values()) if cart else 0}

@app.route('/')
def home():
    products = Product.query.order_by(Product.id).all()
    return render_template('home.html', products=products)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('home'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        if not username or not email or not password:
            flash('All fields are required.', 'error')
        elif User.query.filter((User.username == username) | (User.email == email)).first():
            flash('Username or email already taken.', 'error')
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash('Account created! Please log in.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('home'))
    if request.method == 'POST':
        ident = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter((User.username == ident) | (User.email == ident.lower())).first()
        if user and user.check_password(password):
            login_user(user)
            flash(f'Welcome back, {user.username}!', 'success')
            return redirect(url_for('home'))
        flash('Invalid credentials.', 'error')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Logged out.', 'success')
    return redirect(url_for('home'))

@app.route('/product/<int:pid>', methods=['GET', 'POST'])
def product(pid):
    p = Product.query.get_or_404(pid)
    if request.method == 'POST':
        if not current_user.is_authenticated:
            flash('Please log in to leave a comment.', 'error')
            return redirect(url_for('login'))
        content = request.form.get('content', '').strip()
        if content:
            c = Comment(content=content, user_id=current_user.id, product_id=p.id)
            db.session.add(c)
            db.session.commit()
            flash('Comment posted!', 'success')
        return redirect(url_for('product', pid=p.id))
    comments = Comment.query.filter_by(product_id=p.id).order_by(Comment.created_at.desc()).all()
    return render_template('product.html', product=p, comments=comments)

@app.route('/cart/add/<int:pid>', methods=['POST'])
def add_to_cart(pid):
    p = Product.query.get_or_404(pid)
    cart = cart_data()
    key = str(p.id)
    cart[key] = cart.get(key, 0) + 1
    save_cart(cart)
    flash(f'Added {p.name} to cart.', 'success')
    return redirect(request.referrer or url_for('home'))

@app.route('/cart/update/<int:pid>', methods=['POST'])
def update_cart(pid):
    cart = cart_data()
    key = str(pid)
    qty = int(request.form.get('quantity', 0))
    if qty <= 0:
        cart.pop(key, None)
    else:
        cart[key] = qty
    save_cart(cart)
    return redirect(url_for('cart'))

@app.route('/cart')
def cart():
    cart = cart_data()
    items = []
    total = 0
    for pid_str, qty in cart.items():
        p = Product.query.get(int(pid_str))
        if p:
            items.append({'product': p, 'quantity': qty, 'subtotal': p.price * qty})
            total += p.price * qty
    return render_template('cart.html', items=items, total=total)

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    cart = cart_data()
    if not cart:
        flash('Your cart is empty.', 'error')
        return redirect(url_for('home'))
    if request.method == 'POST':
        total = 0
        order = Order(user_id=current_user.id, total=0)
        db.session.add(order)
        db.session.flush()
        for pid_str, qty in cart.items():
            p = Product.query.get(int(pid_str))
            if p and qty > 0:
                oi = OrderItem(order_id=order.id, product_id=p.id, quantity=qty, price_at_purchase=p.price)
                db.session.add(oi)
                total += p.price * qty
        order.total = total
        db.session.commit()
        save_cart({})
        flash('Order placed!', 'success')
        return redirect(url_for('order_detail', oid=order.id))
    items = []
    total = 0
    for pid_str, qty in cart.items():
        p = Product.query.get(int(pid_str))
        if p:
            items.append({'product': p, 'quantity': qty, 'subtotal': p.price * qty})
            total += p.price * qty
    return render_template('checkout.html', items=items, total=total)

@app.route('/orders')
@login_required
def orders():
    my_orders = Order.query.filter_by(user_id=current_user.id).order_by(Order.created_at.desc()).all()
    return render_template('orders.html', orders=my_orders)

@app.route('/order/<int:oid>')
@login_required
def order_detail(oid):
    o = Order.query.get_or_404(oid)
    if o.user_id != current_user.id and not current_user.is_admin:
        abort(403)
    return render_template('order_detail.html', order=o)

@app.route('/admin/orders')
@login_required
@admin_required
def admin_orders():
    all_orders = Order.query.order_by(Order.created_at.desc()).all()
    return render_template('orders.html', orders=all_orders, admin_view=True)

@app.route('/admin/order/<int:oid>/status', methods=['POST'])
@login_required
@admin_required
def admin_update_status(oid):
    o = Order.query.get_or_404(oid)
    o.status = request.form.get('status', 'Pending')
    db.session.commit()
    flash('Status updated.', 'success')
    return redirect(url_for('admin_orders'))

def seed():
    if Product.query.count() == 0:
        products = [
            Product(name='Classic Milk Tea', description='Traditional black tea with creamy milk and chewy tapioca pearls.', price=4.50),
            Product(name='Brown Sugar Boba', description='Fresh milk with caramelized brown sugar syrup and warm boba.', price=5.25),
            Product(name='Matcha Latte', description='Premium Japanese matcha whisked with milk and boba.', price=5.50),
            Product(name='Taro Milk Tea', description='Smooth, sweet taro root blended with milk and boba.', price=5.00),
            Product(name='Strawberry Fruit Tea', description='Refreshing green tea with real strawberry puree and popping boba.', price=5.25),
        ]
        db.session.add_all(products)
    if not User.query.filter_by(username='admin').first():
        admin = User(username='admin', email='admin@boba.local', is_admin=True)
        admin.set_password('admin123')
        db.session.add(admin)
    db.session.commit()

with app.app_context():
    db.create_all()
    seed()

if __name__ == '__main__':
    app.run(debug=True)
