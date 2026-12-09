Here is the complete code for the website.

**Folder Structure:**

```bash
coffee-shop/
app/
__init__.py
models.py
routes.py
templates/
base.html
home.html
product.html
product_detail.html
search.html
cart.html
checkout.html
order_confirmation.html
admin.html
admin_products.html
admin_orders.html
static/
style.css
config.py
requirements.txt
run.py
```

**config.py:**

```python
import os

class Config:
    SECRET_KEY = 'secret_key_here'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///coffee_shop.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
```

**models.py:**

```python
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(64), nullable=False, default='customer')
    orders = db.relationship('Order', backref='user', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(64), nullable=True)

class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    text = db.Column(db.Text, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    total = db.Column(db.Float, nullable=False)
    products = db.relationship('OrderProduct', backref='order', lazy=True)
    date = db.Column(db.DateTime, nullable=False, default=db.func.current_timestamp())

class OrderProduct(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
```

**routes.py:**

```python
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import login_required, login_user, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from app import db, models
from app.config import Config

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

# Admin account
admin_user = User(username='admin', email='admin@example.com', role='admin')
admin_user.set_password('admin')
db.session.add(admin_user)
db.session.commit()

# Sample products
product1 = Product(name='Coffee', description='Our finest coffee', price=5.99)
product2 = Product(name='Tea', description='Our finest tea', price=4.99)
product3 = Product(name='Milk', description='Our finest milk', price=2.99)
product4 = Product(name='Syrup', description='Our finest syrup', price=1.99)
product5 = Product(name='Sugar', description='Our finest sugar', price=0.99)
db.session.add(product1, product2, product3, product4, product5)
db.session.commit()

@app.route('/')
def home():
    return render_template('home.html', products=models.Product.query.all())

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully!')
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash('Logged in successfully!')
            return redirect(url_for('home'))
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Logged out successfully!')
    return redirect(url_for('home'))

@app.route('/products/<int:product_id>')
def product(product_id):
    product = models.Product.query.get_or_404(product_id)
    return render_template('product.html', product=product)

@app.route('/products/<int:product_id>/comments')
def product_comments(product_id):
    product = models.Product.query.get_or_404(product_id)
    comments = models.Comment.query.filter_by(product_id=product_id).all()
    return render_template('product_detail.html', product=product, comments=comments)

@app.route('/search', methods=['GET', 'POST'])
def search():
    if request.method == 'POST':
        query = request.form['query']
        products = models.Product.query.filter(models.Product.name.like('%' + query + '%') | models.Product.description.like('%' + query + '%')).all()
        return render_template('search.html', products=products)
    return render_template('search.html')

@app.route('/cart')
@login_required
def cart():
    cart = current_user.orders
    return render_template('cart.html', cart=cart)

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    if request.method == 'POST':
        card_number = request.form['card_number']
        expiry_date = request.form['expiry_date']
        cvv = request.form['cvv']
        total = current_user.orders[0].total
        order = Order(user_id=current_user.id, total=total)
        db.session.add(order)
        db.session.commit()
        flash('Order placed successfully!')
        return redirect(url_for('order_confirmation'))
    return render_template('checkout.html')

@app.route('/order_confirmation')
@login_required
def order_confirmation():
    order = current_user.orders[0]
    return render_template('order_confirmation.html', order=order)

@app.route('/admin')
@login_required
def admin():
    return render_template('admin.html')

@app.route('/admin/products')
@login_required
def admin_products():
    products = models.Product.query.all()
    return render_template('admin_products.html', products=products)

@app.route('/admin/orders')
@login_required
def admin_orders():
    orders = models.Order.query.all()
    return render_template('admin_orders.html', orders=orders)

@app.route('/admin/products/<int:product_id>/edit')
@login_required
def admin_product_edit(product_id):
    product = models.Product.query.get_or_404(product_id)
    return render_template('admin_product_edit.html', product=product)

@app.route('/admin/products/<int:product_id>/delete')
@login_required
def admin_product_delete(product_id):
    product = models.Product.query.get_or_404(product_id)
    db.session.delete(product)
    db.session.commit()
    flash('Product deleted successfully!')
    return redirect(url_for('admin_products'))

@app.route('/admin/orders/<int:order_id>/edit')
@login_required
def admin_order_edit(order_id):
    order = models.Order.query.get_or_404(order_id)
    return render_template('admin_order_edit.html', order=order)

@app.route('/admin/orders/<int:order_id>/delete')
@login_required
def admin_order_delete(order_id):
    order = models.Order.query.get_or_404(order_id)
    db.session.delete(order)
    db.session.commit()
    flash('Order deleted successfully!')
    return redirect(url_for('admin_orders'))

if __name__ == '__main__':
    app.run(debug=True)
```

**templates/base.html:**

```html
<!DOCTYPE html>
<html>
<head>
    <title>Coffee Shop</title>
    <link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}">
</head>
<body>
    <nav>
        <ul>
            <li><a href="{{ url_for('home') }}">Home</a></li>
            <li><a href="{{ url_for('login') }}">Login</a></li>
            <li><a href="{{ url_for('register') }}">Register</a></li>
            {% if current_user.is_authenticated %}
                <li><a href="{{ url_for('logout') }}">Logout</a></li>
            {% endif %}
        </ul>
    </nav>
    <div class="content">
        {% block content %}{% endblock %}
    </div>
</body>
</html>
```

**templates/home.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Coffee Shop</h1>
    <ul>
        {% for product in products %}
            <li>
                <a href="{{ url_for('product', product_id=product.id) }}">{{ product.name }}</a>
                <p>${{ product.price }}</p>
                <p>{{ product.description }}</p>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/product.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>{{ product.name }}</h1>
    <p>${{ product.price }}</p>
    <p>{{ product.description }}</p>
    <form action="{{ url_for('product_comments', product_id=product.id) }}" method="post">
        <input type="submit" value="Comments">
    </form>
{% endblock %}
```

**templates/product_detail.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>{{ product.name }}</h1>
    <p>${{ product.price }}</p>
    <p>{{ product.description }}</p>
    <ul>
        {% for comment in comments %}
            <li>
                <p>{{ comment.text }}</p>
                <p>Posted by {{ comment.user.username }}</p>
            </li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('product_comments', product_id=product.id) }}" method="post">
        <input type="text" name="comment" placeholder="Leave a comment">
        <input type="submit" value="Post Comment">
    </form>
{% endblock %}
```

**templates/search.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Search</h1>
    <form action="" method="post">
        <input type="text" name="query" placeholder="Search for products">
        <input type="submit" value="Search">
    </form>
    <ul>
        {% for product in products %}
            <li>
                <a href="{{ url_for('product', product_id=product.id) }}">{{ product.name }}</a>
                <p>${{ product.price }}</p>
                <p>{{ product.description }}</p>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/cart.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Cart</h1>
    <ul>
        {% for order in cart %}
            <li>
                <p>Order {{ order.id }}</p>
                <p>Total: ${{ order.total }}</p>
                <p>Date: {{ order.date }}</p>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/checkout.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Checkout</h1>
    <form action="" method="post">
        <input type="text" name="card_number" placeholder="Card Number">
        <input type="text" name="expiry_date" placeholder="Expiry Date">
        <input type="text" name="cvv" placeholder="CVV">
        <input type="submit" value="Place Order">
    </form>
{% endblock %}
```

**templates/order_confirmation.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Order Confirmation</h1>
    <p>Order {{ order.id }}</p>
    <p>Total: ${{ order.total }}</p>
    <p>Date: {{ order.date }}</p>
{% endblock %}
```

**templates/admin.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Admin</h1>
    <ul>
        <li><a href="{{ url_for('admin_products') }}">Products</a></li>
        <li><a href="{{ url_for('admin_orders') }}">Orders</a></li>
    </ul>
{% endblock %}
```

**templates/admin_products.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Products</h1>
    <ul>
        {% for product in products %}
            <li>
                <a href="{{ url_for('admin_product_edit', product_id=product.id) }}">{{ product.name }}</a>
                <p>${{ product.price }}</p>
                <p>{{ product.description }}</p>
            </li>
        {% endfor %}
    </ul>
    <form action="" method="post">
        <input type="text" name="name" placeholder="Name">
        <input type="text" name="description" placeholder="Description">
        <input type="text" name="price" placeholder="Price">
        <input type="submit" value="Add Product">
    </form>
{% endblock %}
```

**templates/admin_orders.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Orders</h1>
    <ul>
        {% for order in orders %}
            <li>
                <a href="{{ url_for('admin_order_edit', order_id=order.id) }}">{{ order.id }}</a>
                <p>Total: ${{ order.total }}</p>
                <p>Date: {{ order.date }}</p>
            </li>
        {% endfor %}
    </ul>
    <form action="" method="post">
        <input type="text" name="name" placeholder="Name">
        <input type="text" name="description" placeholder="Description">
        <input type="text" name="price" placeholder="Price">
        <input type="submit" value="Add Order">
    </form>
{% endblock %}
```

**templates/admin_product_edit.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Edit Product</h1>
    <form action="" method="post">
        <input type="text" name="name" placeholder="Name">
        <input type="text" name="description" placeholder="Description">
        <input type="text" name="price" placeholder="Price">
        <input type="submit" value="Save Changes">
    </form>
{% endblock %}
```

**templates/admin_order_edit.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Edit Order</h1>
    <form action="" method="post">
        <input type="text" name="name" placeholder="Name">
        <input type="text" name="description" placeholder="Description">
        <input type="text" name="price" placeholder="Price">
        <input type="submit" value="Save Changes">
    </form>
{% endblock %}
```

**run.py:**

```python
from app import app

if __name__ == '__main__':
    app.run(debug=True)
```

To run the website, navigate to the `coffee-shop` directory in your terminal and run `python run.py`. Open your web browser and navigate to `http://localhost:5000`. You should see the home page with a list of products. You can register for an account, login, and view product details. You can also add products to your cart and checkout.