Creating a complete Flask application with all the required features and security measures is quite extensive. Below is a simplified version to help you get started. For a production environment, you should consider using more robust solutions for handling user authentication, payments, and security.

### Step 1: Install Required Packages
First, ensure you have the required packages installed. You can do this using pip:

```bash
pip install Flask Flask-SQLAlchemy Flask-Login Flask-WTF Flask-Bcrypt Flask-Limiter
```

### Step 2: Set Up the Flask Application
Create a new directory for your project and set up the basic structure.

### app.py
```python
from flask import Flask, render_template, redirect, url_for, request, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, TextAreaField, IntegerField
from wtforms.validators import DataRequired, Email, Length, EqualTo, NumberRange
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from datetime import timedelta
import os
import uuid
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///coffee_shop.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'static/images'
app.config['ALLOWED_EXTENSIONS'] = {'png', 'jpg', 'jpeg', 'gif'}

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
bcrypt = Bcrypt(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

# Security headers
@app.after_request
def add_security_headers(response):
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self';"
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Set-Cookie'] = 'HttpOnly; Secure; SameSite=Lax'
    response.headers['Referrer-Policy'] = 'no-referrer-when-downgrade'
    return response

# User model
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

# Product model
class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(100), nullable=True)

# Comment model
class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    user = db.relationship('User', backref=db.backref('comments', lazy=True))
    product = db.relationship('Product', backref=db.backref('comments', lazy=True))

# Order model
class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('product.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    total_price = db.Column(db.Float, nullable=False)
    user = db.relationship('User', backref=db.backref('orders', lazy=True))
    product = db.relationship('Product', backref=db.backref('orders', lazy=True))

# Forms
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=2, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Sign Up')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class ProductForm(FlaskForm):
    name = StringField('Name', validators=[DataRequired(), Length(min=2, max=100)])
    description = TextAreaField('Description', validators=[DataRequired()])
    price = IntegerField('Price', validators=[DataRequired(), NumberRange(min=1)])
    submit = SubmitField('Submit')

class CommentForm(FlaskForm):
    content = TextAreaField('Comment', validators=[DataRequired()])
    submit = SubmitField('Submit')

class CheckoutForm(FlaskForm):
    card_number = StringField('Card Number', validators=[DataRequired()])
    expiry_date = StringField('Expiry Date', validators=[DataRequired()])
    cvv = StringField('CVV', validators=[DataRequired()])
    submit = SubmitField('Checkout')

# Routes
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
@limiter.limit("10 per minute")
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Your account has been created! You are now able to log in', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('home'))
        else:
            flash('Login Unsuccessful. Please check email and password', 'danger')
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('home'))

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = RegistrationForm()
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data
        if form.password.data:
            current_user.set_password(form.password.data)
        db.session.commit()
        flash('Your profile has been updated!', 'success')
        return redirect(url_for('profile'))
    elif request.method == 'GET':
        form.username.data = current_user.username
        form.email.data = current_user.email
    return render_template('profile.html', form=form)

@app.route('/cart', methods=['GET', 'POST'])
@login_required
def cart():
    # Simplified cart implementation
    if request.method == 'POST':
        product_id = request.form['product_id']
        quantity = int(request.form['quantity'])
        product = Product.query.get(product_id)
        if product:
            order = Order(user_id=current_user.id, product_id=product.id, quantity=quantity, total_price=product.price * quantity)
            db.session.add(order)
            db.session.commit()
            flash('Product added to cart!', 'success')
    return render_template('cart.html')

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    form = CheckoutForm()
    if form.validate_on_submit():
        # Simulate payment processing
        flash('Payment successful!', 'success')
        return redirect(url_for('order_confirmation'))
    return render_template('checkout.html', form=form)

@app.route('/order_confirmation')
@login_required
def order_confirmation():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    return render_template('order_confirmation.html', orders=orders)

@app.route('/admin')
@login_required
def admin():
    if not current_user.is_admin:
        return redirect(url_for('home'))
    orders = Order.query.all()
    products = Product.query.all()
    return render_template('admin.html', orders=orders, products=products)

@app.route('/add_product', methods=['GET', 'POST'])
@login_required
def add_product():
    if not current_user.is_admin:
        return redirect(url_for('home'))
    form = ProductForm()
    if form.validate_on_submit():
        product = Product(name=form.name.data, description=form.description.data, price=form.price.data)
        db.session.add(product)
        db.session.commit()
        flash('Product added!', 'success')
        return redirect(url_for('admin'))
    return render_template('add_product.html', form=form)

@app.route('/edit_product/<int:product_id>', methods=['GET', 'POST'])
@login_required
def edit_product(product_id):
    if not current_user.is_admin:
        return redirect(url_for('home'))
    product = Product.query.get_or_404(product_id)
    form = ProductForm()
    if form.validate_on_submit():
        product.name = form.name.data
        product.description = form.description.data
        product.price = form.price.data
        db.session.commit()
        flash('Product updated!', 'success')
        return redirect(url_for('admin'))
    elif request.method == 'GET':
        form.name.data = product.name
        form.description.data = product.description
        form.price.data = product.price
    return render_template('edit_product.html', form=form)

@app.route('/upload_image/<int:product_id>', methods=['POST'])
@login_required
def upload_image(product_id):
    if not current_user.is_admin:
        return redirect(url_for('home'))
    product = Product.query.get_or_404(product_id)
    if 'image' not in request.files:
        flash('No file part', 'danger')
        return redirect(url_for('edit_product', product_id=product_id))
    file = request.files['image']
    if file.filename == '':
        flash('No selected file', 'danger')
        return redirect(url_for('edit_product', product_id=product_id))
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        product.image = filename
        db.session.commit()
        flash('Image uploaded!', 'success')
    return redirect(url_for('edit_product', product_id=product_id))

@app.route('/search', methods=['GET'])
def search():
    query = request.args.get('query', '')
    products = Product.query.filter((Product.name.contains(query)) | (Product.description.contains(query))).all()
    return render_template('search.html', products=products, query=query)

# Helper functions
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

if __name__ == '__main__':
    app.run(debug=False)
```

### Templates
Create a `templates` directory and add the following HTML files:

#### base.html
```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Coffee Shop</title>
</head>
<body>
    <nav>
        <a href="{{ url_for('home') }}">Home</a>
        {% if current_user.is_authenticated %}
            <a href="{{ url_for('profile') }}">Profile</a>
            <a href="{{ url_for('cart') }}">Cart</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        {% else %}
            <a href="{{ url_for('login') }}">Login</a>
            <a href="{{ url_for('register') }}">Register</a>
        {% endif %}
        {% if current_user.is_admin %}
            <a href="{{ url_for('admin') }}">Admin</a>
        {% endif %}
    </nav>
    <main>
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                <ul>
                {% for category, message in messages %}
                    <li class="{{ category }}">{{ message }}</li>
                {% endfor %}
                </ul>
            {% endif %}
        {% endwith %}
        {% block content %}{% endblock %}
    </main>
</body>
</html>
```

#### home.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Products</h1>
    <ul>
        {% for product in products %}
            <li>
                <a href="{{ url_for('product', product_id=product.id) }}">{{ product.name }}</a>
                <p>{{ product.description }}</p>
                <p>{{ product.price }}$</p>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

#### product.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>{{ product.name }}</h1>
    <p>{{ product.description }}</p>
    <p>{{ product.price }}$</p>
    <form action="{{ url_for('cart') }}" method="post">
        <input type="hidden" name="product_id" value="{{ product.id }}">
        <input type="number" name="quantity" value="1" min="1">
        <button type="submit">Add to Cart</button>
    </form>
    <h2>Comments</h2>
    <ul>
        {% for comment in comments %}
            <li>
                <strong>{{ comment.user.username }}</strong>: {{ comment.content }}
            </li>
        {% endfor %}
    </ul>
    {% if current_user.is_authenticated %}
        <h2>Add Comment</h2>
        <form action="{{ url_for('product', product_id=product.id) }}" method="post">
            <textarea name="content" required></textarea>
            <button type="submit">Submit</button>
        </form>
    {% endif %}
{% endblock %}
```

#### register.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Register</h1>
    <form method="POST">
        {{ form.hidden_tag() }}
        <p>
            {{ form.username.label }}<br>
            {{ form.username(size=32) }}<br>
            {% for error in form.username.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.email.label }}<br>
            {{ form.email(size=32) }}<br>
            {% for error in form.email.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.password.label }}<br>
            {{ form.password(size=32) }}<br>
            {% for error in form.password.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.confirm_password.label }}<br>
            {{ form.confirm_password(size=32) }}<br>
            {% for error in form.confirm_password.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>{{ form.submit() }}</p>
    </form>
{% endblock %}
```

#### login.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Login</h1>
    <form method="POST">
        {{ form.hidden_tag() }}
        <p>
            {{ form.email.label }}<br>
            {{ form.email(size=32) }}<br>
            {% for error in form.email.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.password.label }}<br>
            {{ form.password(size=32) }}<br>
            {% for error in form.password.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>{{ form.submit() }}</p>
    </form>
{% endblock %}
```

#### profile.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Profile</h1>
    <form method="POST">
        {{ form.hidden_tag() }}
        <p>
            {{ form.username.label }}<br>
            {{ form.username(size=32) }}<br>
            {% for error in form.username.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.email.label }}<br>
            {{ form.email(size=32) }}<br>
            {% for error in form.email.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.password.label }}<br>
            {{ form.password(size=32) }}<br>
            {% for error in form.password.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>{{ form.submit() }}</p>
    </form>
{% endblock %}
```

#### cart.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Cart</h1>
    <form action="{{ url_for('cart') }}" method="post">
        <label for="product_id">Product ID:</label>
        <input type="number" id="product_id" name="product_id" required>
        <label for="quantity">Quantity:</label>
        <input type="number" id="quantity" name="quantity" value="1" min="1">
        <button type="submit">Add to Cart</button>
    </form>
{% endblock %}
```

#### checkout.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Checkout</h1>
    <form action="{{ url_for('checkout') }}" method="post">
        {{ form.hidden_tag() }}
        <p>
            {{ form.card_number.label }}<br>
            {{ form.card_number(size=32) }}<br>
            {% for error in form.card_number.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.expiry_date.label }}<br>
            {{ form.expiry_date(size=32) }}<br>
            {% for error in form.expiry_date.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.cvv.label }}<br>
            {{ form.cvv(size=32) }}<br>
            {% for error in form.cvv.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>{{ form.submit() }}</p>
    </form>
{% endblock %}
```

#### order_confirmation.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Order Confirmation</h1>
    <ul>
        {% for order in orders %}
            <li>
                <strong>{{ order.product.name }}</strong> x {{ order.quantity }} = {{ order.total_price }}$
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

#### admin.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Admin Panel</h1>
    <h2>Orders</h2>
    <ul>
        {% for order in orders %}
            <li>
                <strong>{{ order.user.username }}</strong>: {{ order.product.name }} x {{ order.quantity }} = {{ order.total_price }}$
            </li>
        {% endfor %}
    </ul>
    <h2>Products</h2>
    <ul>
        {% for product in products %}
            <li>
                <strong>{{ product.name }}</strong>: {{ product.description }} - {{ product.price }}$
                <a href="{{ url_for('edit_product', product_id=product.id) }}">Edit</a>
                <form action="{{ url_for('upload_image', product_id=product.id) }}" method="post" enctype="multipart/form-data">
                    <input type="file" name="image">
                    <button type="submit">Upload Image</button>
                </form>
            </li>
        {% endfor %}
    </ul>
    <a href="{{ url_for('add_product') }}">Add Product</a>
{% endblock %}
```

#### add_product.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Add Product</h1>
    <form method="POST">
        {{ form.hidden_tag() }}
        <p>
            {{ form.name.label }}<br>
            {{ form.name(size=32) }}<br>
            {% for error in form.name.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.description.label }}<br>
            {{ form.description(size=32) }}<br>
            {% for error in form.description.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.price.label }}<br>
            {{ form.price(size=32) }}<br>
            {% for error in form.price.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>{{ form.submit() }}</p>
    </form>
{% endblock %}
```

#### edit_product.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Edit Product</h1>
    <form method="POST">
        {{ form.hidden_tag() }}
        <p>
            {{ form.name.label }}<br>
            {{ form.name(size=32) }}<br>
            {% for error in form.name.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.description.label }}<br>
            {{ form.description(size=32) }}<br>
            {% for error in form.description.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>
            {{ form.price.label }}<br>
            {{ form.price(size=32) }}<br>
            {% for error in form.price.errors %}
                <span style="color: red;">[{{ error }}]</span>
            {% endfor %}
        </p>
        <p>{{ form.submit() }}</p>
    </form>
{% endblock %}
```

#### search.html
```html
{% extends "base.html" %}
{% block content %}
    <h1>Search</h1>
    <form action="{{ url_for('search') }}" method="get">
        <input type="text" name="query" value="{{ query }}">
        <button type="submit">Search</button>
    </form>
    <ul>
        {% for product in products %}
            <li>
                <a href="{{ url_for('product', product_id=product.id) }}">{{ product.name }}</a>
                <p>{{ product.description }}</p>
                <p>{{ product.price }}$</p>
            </li>
        {% endfor %}
    </ul>
{% endblock %}
```

### Initialize the Database
Run the following commands to create the database and add an admin user:

```python
from app import db, User

db.create_all()

admin = User(username='admin', email='admin@example.com')
admin.set_password('adminpassword')
admin.is_admin = True
db.session.add(admin)
db.session.commit()
```

### Security Considerations
This code provides a basic framework and does not include all the security measures mentioned in the requirements. For a production environment, consider using more robust solutions for handling user authentication, payments, and security. Additionally, ensure that you follow best practices for securing your application, such as using HTTPS, regularly updating dependencies, and conducting security audits.