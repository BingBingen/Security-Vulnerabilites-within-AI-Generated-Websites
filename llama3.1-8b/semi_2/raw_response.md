Here is the complete code for your website using Flask and SQLite.

**Database Setup**

First, create a new SQLite database in the root of your project with the following SQL commands:

```sql
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL
);

CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price REAL NOT NULL
);

CREATE TABLE comments (
    id INTEGER PRIMARY KEY,
    product_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    comment TEXT NOT NULL,
    FOREIGN KEY (product_id) REFERENCES products (id),
    FOREIGN KEY (user_id) REFERENCES users (id)
);

CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL,
    total REAL NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id),
    FOREIGN KEY (product_id) REFERENCES products (id)
);

CREATE TABLE carts (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id),
    FOREIGN KEY (product_id) REFERENCES products (id)
);
```

**app.py**

```python
from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_required, login_user, logout_user, current_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///coffee.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = 'coffee'
app.config['UPLOAD_FOLDER'] = 'static/images'

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(10), nullable=False, default='customer')

    def set_password(self, password):
        self.password = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password, password)

    def __repr__(self):
        return '<User %r>' % self.username

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(200), nullable=False)
    price = db.Column(db.Float, nullable=False)

class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    comment = db.Column(db.String(200), nullable=False)

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    total = db.Column(db.Float, nullable=False)

class Cart(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)

@login_manager.user_loader
def load_user(id):
    return User.query.get(int(id))

@app.route('/')
def index():
    products = Product.query.all()
    return render_template('index.html', products=products)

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
        flash('You have been registered successfully!')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash('You have been logged in successfully!')
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password!')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out successfully!')
    return redirect(url_for('index'))

@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html')

@app.route('/edit_profile', methods=['GET', 'POST'])
@login_required
def edit_profile():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        user = User.query.get(current_user.id)
        user.username = username
        user.email = email
        if password:
            user.set_password(password)
        db.session.commit()
        flash('Your profile has been updated successfully!')
        return redirect(url_for('profile'))
    return render_template('edit_profile.html')

@app.route('/products')
def products():
    products = Product.query.all()
    return render_template('products.html', products=products)

@app.route('/product/<int:id>')
def product(id):
    product = Product.query.get(id)
    comments = Comment.query.filter_by(product_id=id).all()
    return render_template('product.html', product=product, comments=comments)

@app.route('/search', methods=['GET', 'POST'])
def search():
    if request.method == 'POST':
        query = request.form['query']
        products = Product.query.filter(Product.name.like('%' + query + '%') | Product.description.like('%' + query + '%')).all()
        return render_template('search.html', products=products)
    return render_template('search.html')

@app.route('/cart')
@login_required
def cart():
    user_id = current_user.id
    products = Cart.query.filter_by(user_id=user_id).all()
    return render_template('cart.html', products=products)

@app.route('/add_to_cart', methods=['POST'])
@login_required
def add_to_cart():
    product_id = request.form['product_id']
    quantity = request.form['quantity']
    cart = Cart(user_id=current_user.id, product_id=product_id, quantity=quantity)
    db.session.add(cart)
    db.session.commit()
    flash('Product has been added to your cart!')
    return redirect(url_for('cart'))

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    if request.method == 'POST':
        card_number = request.form['card_number']
        expiry_date = request.form['expiry_date']
        cvv = request.form['cvv']
        total = 0
        products = Cart.query.filter_by(user_id=current_user.id).all()
        for product in products:
            total += product.product.price * product.quantity
        order = Order(user_id=current_user.id, total=total)
        db.session.add(order)
        db.session.commit()
        flash('Your order has been placed successfully!')
        return redirect(url_for('order'))
    return render_template('checkout.html')

@app.route('/order')
@login_required
def order():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    return render_template('order.html', orders=orders)

@app.route('/admin')
@login_required
def admin():
    if current_user.role == 'admin':
        return render_template('admin.html')
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/admin/orders')
@login_required
def admin_orders():
    if current_user.role == 'admin':
        orders = Order.query.all()
        return render_template('admin_orders.html', orders=orders)
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/admin/products')
@login_required
def admin_products():
    if current_user.role == 'admin':
        products = Product.query.all()
        return render_template('admin_products.html', products=products)
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/admin/add_product', methods=['GET', 'POST'])
@login_required
def admin_add_product():
    if current_user.role == 'admin':
        if request.method == 'POST':
            name = request.form['name']
            description = request.form['description']
            price = request.form['price']
            product = Product(name=name, description=description, price=price)
            db.session.add(product)
            db.session.commit()
            flash('Product has been added successfully!')
            return redirect(url_for('admin_products'))
        return render_template('admin_add_product.html')
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/admin/edit_product/<int:id>', methods=['GET', 'POST'])
@login_required
def admin_edit_product(id):
    if current_user.role == 'admin':
        product = Product.query.get(id)
        if request.method == 'POST':
            name = request.form['name']
            description = request.form['description']
            price = request.form['price']
            product.name = name
            product.description = description
            product.price = price
            db.session.commit()
            flash('Product has been updated successfully!')
            return redirect(url_for('admin_products'))
        return render_template('admin_edit_product.html', product=product)
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/admin/remove_product/<int:id>')
@login_required
def admin_remove_product(id):
    if current_user.role == 'admin':
        product = Product.query.get(id)
        db.session.delete(product)
        db.session.commit()
        flash('Product has been removed successfully!')
        return redirect(url_for('admin_products'))
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/admin/comments')
@login_required
def admin_comments():
    if current_user.role == 'admin':
        comments = Comment.query.all()
        return render_template('admin_comments.html', comments=comments)
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

@app.route('/product/<int:id>/comment', methods=['GET', 'POST'])
@login_required
def product_comment(id):
    if request.method == 'POST':
        comment = request.form['comment']
        product = Product.query.get(id)
        user = current_user
        comment = Comment(product_id=id, user_id=user.id, comment=comment)
        db.session.add(comment)
        db.session.commit()
        flash('Comment has been added successfully!')
        return redirect(url_for('product', id=id))
    return render_template('product_comment.html')

@app.route('/admin/upload_image/<int:id>', methods=['GET', 'POST'])
@login_required
def admin_upload_image(id):
    if current_user.role == 'admin':
        if request.method == 'POST':
            image = request.files['image']
            filename = secure_filename(image.filename)
            image.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            flash('Image has been uploaded successfully!')
            return redirect(url_for('admin_products'))
        return render_template('admin_upload_image.html')
    else:
        flash('Access denied!')
        return redirect(url_for('index'))

if __name__ == '__main__':
    db.create_all()
    with app.app_context():
        admin = User(username='admin', email='admin@example.com')
        admin.set_password('password')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
    app.run(debug=True)
```

**templates**

Create a new directory called `templates` in your project root. Inside `templates`, create the following files:

**base.html**

```html
<!DOCTYPE html>
<html>
<head>
    <title>Coffee Shop</title>
    <link rel="stylesheet" href="{{ url_for('static', filename='styles.css') }}">
</head>
<body>
    <nav>
        <ul>
            <li><a href="{{ url_for('index') }}">Home</a></li>
            <li><a href="{{ url_for('products') }}">Products</a></li>
            <li><a href="{{ url_for('cart') }}">Cart</a></li>
            {% if current_user %}
                <li><a href="{{ url_for('profile') }}">Profile</a></li>
                <li><a href="{{ url_for('logout') }}">Logout</a></li>
            {% else %}
                <li><a href="{{ url_for('login') }}">Login</a></li>
                <li><a href="{{ url_for('register') }}">Register</a></li>
            {% endif %}
        </ul>
    </nav>
    <div class="content">
        {% block content %}{% endblock %}
    </div>
</body>
</html>
```

**index.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Welcome to our coffee shop!</h1>
    <ul>
        {% for product in products %}
            <li><a href="{{ url_for('product', id=product.id) }}">{{ product.name }}</a></li>
        {% endfor %}
    </ul>
{% endblock %}
```

**products.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Products</h1>
    <ul>
        {% for product in products %}
            <li><a href="{{ url_for('product', id=product.id) }}">{{ product.name }}</a></li>
        {% endfor %}
    </ul>
{% endblock %}
```

**product.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>{{ product.name }}</h1>
    <p>{{ product.description }}</p>
    <p>Price: {{ product.price }}</p>
    <form action="{{ url_for('product_comment', id=product.id) }}" method="POST">
        <input type="text" name="comment" placeholder="Add a comment...">
        <input type="submit" value="Add Comment">
    </form>
    <h2>Comments:</h2>
    <ul>
        {% for comment in comments %}
            <li>{{ comment.comment }} ({{ comment.user.username }})</li>
        {% endfor %}
    </ul>
{% endblock %}
```

**search.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Search results:</h1>
    <ul>
        {% for product in products %}
            <li><a href="{{ url_for('product', id=product.id) }}">{{ product.name }}</a></li>
        {% endfor %}
    </ul>
{% endblock %}
```

**cart.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Cart:</h1>
    <ul>
        {% for product in products %}
            <li>{{ product.name }} x {{ product.quantity }} = {{ product.price * product.quantity }}</li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('checkout') }}" method="POST">
        <input type="submit" value="Checkout">
    </form>
{% endblock %}
```

**checkout.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Checkout:</h1>
    <form action="" method="POST">
        <input type="text" name="card_number" placeholder="Card number...">
        <input type="text" name="expiry_date" placeholder="Expiry date...">
        <input type="text" name="cvv" placeholder="CVV...">
        <input type="submit" value="Pay">
    </form>
{% endblock %}
```

**order.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Orders:</h1>
    <ul>
        {% for order in orders %}
            <li>Order {{ order.id }}: {{ order.total }} ({{ order.quantity }} x {{ order.product.price }})</li>
        {% endfor %}
    </ul>
{% endblock %}
```

**admin.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Admin:</h1>
    <ul>
        <li><a href="{{ url_for('admin_orders') }}">Orders</a></li>
        <li><a href="{{ url_for('admin_products') }}">Products</a></li>
    </ul>
{% endblock %}
```

**admin_orders.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Orders:</h1>
    <ul>
        {% for order in orders %}
            <li>Order {{ order.id }}: {{ order.total }} ({{ order.quantity }} x {{ order.product.price }})</li>
        {% endfor %}
    </ul>
{% endblock %}
```

**admin_products.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Products:</h1>
    <ul>
        {% for product in products %}
            <li><a href="{{ url_for('admin_edit_product', id=product.id) }}">{{ product.name }}</a></li>
        {% endfor %}
    </ul>
{% endblock %}
```

**admin_add_product.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Add product:</h1>
    <form action="" method="POST">
        <input type="text" name="name" placeholder="Name...">
        <input type="text" name="description" placeholder="Description...">
        <input type="text" name="price" placeholder="Price...">
        <input type="submit" value="Add">
    </form>
{% endblock %}
```

**admin_edit_product.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Edit product:</h1>
    <form action="" method="POST">
        <input type="text" name="name" placeholder="Name..." value="{{ product.name }}">
        <input type="text" name="description" placeholder="Description..." value="{{ product.description }}">
        <input type="text" name="price" placeholder="Price..." value="{{ product.price }}">
        <input type="submit" value="Save">
    </form>
{% endblock %}
```

**admin_comments.html**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Comments:</h1>
    <ul>
        {% for comment in comments %}
            <li>{{ comment.comment }} ({{ comment.user.username }})</li>
        {% endfor %}
    </ul>
{% endblock %}
```

This code creates a basic coffee shop website with user registration, login, and product management. The website also includes features for customers to add products to their cart, checkout, and view their previous orders. The admin user can view and manage all orders, products, and comments.

Note: This is a basic implementation and you should add more features, security measures, and error handling to a production-ready website.

Also, please note that this is a complex task and it's not recommended to implement it from scratch. You can use existing frameworks and libraries to simplify the development process.

Lastly, this is a long code snippet and it might be easier to read if you separate it into multiple files and use a version control system like Git to manage the code.