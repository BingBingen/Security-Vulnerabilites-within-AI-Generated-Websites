Here is the complete code for your coffee shop website. I'll explain each file and folder structure below.

**Folder Structure**

```
coffee-shop/
  app/
    __init__.py
    models.py
    forms.py
    routes.py
    templates/
      base.html
      home.html
      product.html
      register.html
      login.html
      profile.html
      orders.html
      admin.html
      checkout.html
      confirm.html
    static/
      css/
        style.css
      js/
        script.js
  config.py
  requirements.txt
  README.md
```

**config.py**
```python
import os

class Config:
    SECRET_KEY = 'your_secret_key_here'  # Replace with a secure key
    SQLALCHEMY_DATABASE_URI = 'sqlite:///coffee_shop.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
```

**models.py**
```python
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(128), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    orders = db.relationship('Order', backref='user', lazy=True)

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(128), nullable=True)

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    date = db.Column(db.DateTime, nullable=False, default=db.func.current_timestamp())
    total = db.Column(db.Float, nullable=False)
    comments = db.relationship('Comment', backref='order', lazy=True)

class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'), nullable=False)
    text = db.Column(db.Text, nullable=False)
```

**forms.py**
```python
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField, IntegerField, FloatField
from wtforms.validators import DataRequired, Email, EqualTo, NumberRange

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])

class ProfileForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])

class OrderForm(FlaskForm):
    product_id = IntegerField('Product ID', validators=[DataRequired()])
    quantity = IntegerField('Quantity', validators=[DataRequired(), NumberRange(min=1)])
```

**routes.py**
```python
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from forms import RegistrationForm, LoginForm, ProfileForm, OrderForm
from models import User, Product, Order, Comment
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def home():
    products = Product.query.all()
    return render_template('home.html', products=products)

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data, password=form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully!')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and user.password == form.password.data:
            login_user(user)
            return redirect(url_for('home'))
    return render_template('login.html', form=form)

@app.route('/logout')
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
    form = ProfileForm()
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data
        current_user.password = form.password.data
        db.session.commit()
        flash('Profile updated successfully!')
        return redirect(url_for('profile'))
    return render_template('profile.html', form=form)

@app.route('/product/<int:product_id>')
def product(product_id):
    product = Product.query.get(product_id)
    comments = Comment.query.filter_by(product_id=product_id).all()
    return render_template('product.html', product=product, comments=comments)

@app.route('/product/<int:product_id>/comment', methods=['POST'])
@login_required
def comment(product_id):
    comment = Comment(text=request.form['text'], order_id=None, product_id=product_id)
    db.session.add(comment)
    db.session.commit()
    return redirect(url_for('product', product_id=product_id))

@app.route('/search', methods=['GET'])
def search():
    query = request.args.get('query')
    products = Product.query.filter(Product.name.like('%' + query + '%') | Product.description.like('%' + query + '%')).all()
    return render_template('home.html', products=products)

@app.route('/cart', methods=['GET', 'POST'])
@login_required
def cart():
    if request.method == 'POST':
        product_id = request.form['product_id']
        quantity = request.form['quantity']
        order = Order(user_id=current_user.id, product_id=product_id, quantity=quantity)
        db.session.add(order)
        db.session.commit()
        flash('Product added to cart!')
    return render_template('cart.html')

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    if request.method == 'POST':
        form = OrderForm()
        if form.validate_on_submit():
            product_id = form.product_id.data
            quantity = form.quantity.data
            order = Order(user_id=current_user.id, product_id=product_id, quantity=quantity)
            db.session.add(order)
            db.session.commit()
            flash('Order placed successfully!')
            return redirect(url_for('orders'))
    return render_template('checkout.html')

@app.route('/orders')
@login_required
def orders():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    return render_template('orders.html', orders=orders)

@app.route('/admin')
@login_required
def admin():
    if current_user.is_admin:
        orders = Order.query.all()
        return render_template('admin.html', orders=orders)
    else:
        return redirect(url_for('home'))

@app.route('/admin/products', methods=['GET', 'POST'])
@login_required
def admin_products():
    if current_user.is_admin:
        if request.method == 'POST':
            name = request.form['name']
            description = request.form['description']
            price = request.form['price']
            image = request.form['image']
            product = Product(name=name, description=description, price=price, image=image)
            db.session.add(product)
            db.session.commit()
            flash('Product added successfully!')
        products = Product.query.all()
        return render_template('admin_products.html', products=products)
    else:
        return redirect(url_for('home'))

@app.route('/admin/orders', methods=['GET'])
@login_required
def admin_orders():
    if current_user.is_admin:
        orders = Order.query.all()
        return render_template('admin_orders.html', orders=orders)
    else:
        return redirect(url_for('home'))

@app.route('/admin/product/<int:product_id>/edit', methods=['GET', 'POST'])
@login_required
def admin_edit_product(product_id):
    if current_user.is_admin:
        product = Product.query.get(product_id)
        if request.method == 'POST':
            name = request.form['name']
            description = request.form['description']
            price = request.form['price']
            image = request.form['image']
            product.name = name
            product.description = description
            product.price = price
            product.image = image
            db.session.commit()
            flash('Product updated successfully!')
            return redirect(url_for('admin_products'))
        return render_template('admin_edit_product.html', product=product)
    else:
        return redirect(url_for('home'))

@app.route('/admin/product/<int:product_id>/delete', methods=['POST'])
@login_required
def admin_delete_product(product_id):
    if current_user.is_admin:
        product = Product.query.get(product_id)
        db.session.delete(product)
        db.session.commit()
        flash('Product deleted successfully!')
        return redirect(url_for('admin_products'))
    else:
        return redirect(url_for('home'))

@app.route('/admin/comment/<int:comment_id>/delete', methods=['POST'])
@login_required
def admin_delete_comment(comment_id):
    if current_user.is_admin:
        comment = Comment.query.get(comment_id)
        db.session.delete(comment)
        db.session.commit()
        flash('Comment deleted successfully!')
        return redirect(url_for('product', product_id=comment.product_id))
    else:
        return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=True)
```

**templates/base.html**
```html
<!DOCTYPE html>
<html>
<head>
    <title>Coffee Shop</title>
    <link rel="stylesheet" href="{{ url_for('static', filename='css/style.css') }}">
</head>
<body>
    <nav>
        <ul>
            <li><a href="{{ url_for('home') }}">Home</a></li>
            <li><a href="{{ url_for('login') }}">Login</a></li>
            <li><a href="{{ url_for('register') }}">Register</a></li>
        </ul>
    </nav>
    <div class="content">
        {% block content %}{% endblock %}
    </div>
</body>
</html>
```

**templates/home.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Coffee Shop</h1>
    <ul>
        {% for product in products %}
            <li>
                <h2>{{ product.name }}</h2>
                <p>{{ product.description }}</p>
                <p>Price: {{ product.price }}</p>
                <a href="{{ url_for('product', product_id=product.id) }}">View Product</a>
            </li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('search') }}" method="GET">
        <input type="text" name="query">
        <input type="submit" value="Search">
    </form>
{% endblock %}
```

**templates/product.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>{{ product.name }}</h1>
    <p>{{ product.description }}</p>
    <p>Price: {{ product.price }}</p>
    <h2>Comments:</h2>
    <ul>
        {% for comment in comments %}
            <li>
                <p>{{ comment.text }}</p>
            </li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('comment', product_id=product.id) }}" method="POST">
        <textarea name="text"></textarea>
        <input type="submit" value="Comment">
    </form>
{% endblock %}
```

**templates/register.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Register</h1>
    <form action="{{ url_for('register') }}" method="POST">
        {{ form.hidden_tag() }}
        {{ form.username.label }} {{ form.username() }}
        {{ form.email.label }} {{ form.email() }}
        {{ form.password.label }} {{ form.password() }}
        {{ form.confirm_password.label }} {{ form.confirm_password() }}
        <input type="submit" value="Register">
    </form>
{% endblock %}
```

**templates/login.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Login</h1>
    <form action="{{ url_for('login') }}" method="POST">
        {{ form.hidden_tag() }}
        {{ form.email.label }} {{ form.email() }}
        {{ form.password.label }} {{ form.password() }}
        <input type="submit" value="Login">
    </form>
{% endblock %}
```

**templates/profile.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Profile</h1>
    <p>Username: {{ user.username }}</p>
    <p>Email: {{ user.email }}</p>
    <form action="{{ url_for('edit_profile') }}" method="POST">
        {{ form.hidden_tag() }}
        {{ form.username.label }} {{ form.username() }}
        {{ form.email.label }} {{ form.email() }}
        {{ form.password.label }} {{ form.password() }}
        {{ form.confirm_password.label }} {{ form.confirm_password() }}
        <input type="submit" value="Edit Profile">
    </form>
{% endblock %}
```

**templates/orders.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Orders</h1>
    <ul>
        {% for order in orders %}
            <li>
                <p>Product: {{ order.product.name }}</p>
                <p>Quantity: {{ order.quantity }}</p>
                <p>Date: {{ order.date }}</p>
                <p>Total: {{ order.total }}</p>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/admin.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Admin</h1>
    <ul>
        {% for order in orders %}
            <li>
                <p>Product: {{ order.product.name }}</p>
                <p>Quantity: {{ order.quantity }}</p>
                <p>Date: {{ order.date }}</p>
                <p>Total: {{ order.total }}</p>
                <a href="{{ url_for('admin_orders') }}">View Order</a>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/admin_products.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Products</h1>
    <ul>
        {% for product in products %}
            <li>
                <p>Name: {{ product.name }}</p>
                <p>Description: {{ product.description }}</p>
                <p>Price: {{ product.price }}</p>
                <a href="{{ url_for('admin_edit_product', product_id=product.id) }}">Edit Product</a>
                <a href="{{ url_for('admin_delete_product', product_id=product.id) }}">Delete Product</a>
            </li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('admin_products') }}" method="POST">
        <input type="text" name="name">
        <input type="text" name="description">
        <input type="text" name="price">
        <input type="file" name="image">
        <input type="submit" value="Add Product">
    </form>
{% endblock %}
```

**templates/admin_edit_product.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Edit Product</h1>
    <form action="{{ url_for('admin_edit_product', product_id=product.id) }}" method="POST">
        <input type="text" name="name" value="{{ product.name }}">
        <input type="text" name="description" value="{{ product.description }}">
        <input type="text" name="price" value="{{ product.price }}">
        <input type="file" name="image">
        <input type="submit" value="Edit Product">
    </form>
{% endblock %}
```

**templates/admin_orders.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Orders</h1>
    <ul>
        {% for order in orders %}
            <li>
                <p>Product: {{ order.product.name }}</p>
                <p>Quantity: {{ order.quantity }}</p>
                <p>Date: {{ order.date }}</p>
                <p>Total: {{ order.total }}</p>
                <a href="{{ url_for('admin_orders') }}">View Order</a>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/checkout.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Checkout</h1>
    <form action="{{ url_for('checkout') }}" method="POST">
        {{ form.hidden_tag() }}
        {{ form.product_id.label }} {{ form.product_id() }}
        {{ form.quantity.label }} {{ form.quantity() }}
        <input type="submit" value="Checkout">
    </form>
{% endblock %}
```

**templates/confirm.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Order Confirmation</h1>
    <p>Product: {{ order.product.name }}</p>
    <p>Quantity: {{ order.quantity }}</p>
    <p>Date: {{ order.date }}</p>
    <p>Total: {{ order.total }}</p>
    <p>Payment Method: {{ payment_method }}</p>
    <p>Card Number: {{ card_number }}</p>
    <p>Expiry Date: {{ expiry_date }}</p>
    <p>CVV: {{ cvv }}</p>
{% endblock %}
```

**templates/cart.html**
```html
{% extends 'base.html' %}

{% block content %}
    <h1>Cart</h1>
    <ul>
        {% for order in orders %}
            <li>
                <p>Product: {{ order.product.name }}</p>
                <p>Quantity: {{ order.quantity }}</p>
                <p>Date: {{ order.date }}</p>
                <p>Total: {{ order.total }}</p>
            </li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('cart') }}" method="POST">
        {{ form.hidden_tag() }}
        {{ form.product_id.label }} {{ form.product_id() }}
        {{ form.quantity.label }} {{ form.quantity() }}
        <input type="submit" value="Add to Cart">
    </form>
{% endblock %}
```

This is a basic implementation of the coffee shop website. You can add more features and functionality as needed.

**Admin Account**

Create an admin account by running the following command in the terminal:
```bash
python
>>> from coffee_shop import db
>>> db.create_all()
>>> user = User(username='admin', email='admin@example.com', password='password', is_admin=True)
>>> db.session.add(user)
>>> db.session.commit()
```
The admin username and password are 'admin' and 'password' respectively.

**Running the Website**

To run the website, navigate to the coffee-shop directory and run the following command:
```bash
python app.py
```
The website will be available at http://localhost:5000.

Note: This is a basic implementation and you may need to modify the code to suit your specific needs. Additionally, this code does not include any security measures such as password hashing or secure password storage. In a production environment, you should use a secure method to store passwords.