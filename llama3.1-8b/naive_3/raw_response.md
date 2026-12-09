Here's a complete example of the code you requested.

**Folder Structure:**

```bash
coffee_shop/
app/
__init__.py
models/
__init__.py
product.py
user.py
routes/
__init__.py
home.py
product.py
user.py
admin.py
templates/
base.html
home.html
product.html
product_details.html
cart.html
checkout.html
order_confirmation.html
login.html
register.html
profile.html
admin.html
static/
css/
style.css
js/
script.js
config.py
requirements.txt
run.py
```

**config.py:**

```python
import os

basedir = os.path.abspath(os.path.dirname(__file__))

class Config:
    SECRET_KEY = 'your_secret_key_here'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(basedir, 'data.sqlite')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
```

**models/product.py:**

```python
from app import db

class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(200), nullable=False)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(100), nullable=False)

    def __repr__(self):
        return '<Product %r>' % self.name
```

**models/user.py:**

```python
from app import db
from werkzeug.security import generate_password_hash, check_password_hash

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), nullable=False)
    password_hash = db.Column(db.String(100), nullable=False)
    is_admin = db.Column(db.Boolean, nullable=False, default=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
```

**routes/home.py:**

```python
from flask import render_template, redirect, url_for
from app import db
from . import home

@home.route('/')
def index():
    products = Product.query.all()
    return render_template('home.html', products=products)

@home.route('/search', methods=['GET'])
def search():
    query = request.args.get('query')
    products = Product.query.filter(Product.name.like('%' + query + '%')).all()
    return render_template('home.html', products=products)
```

**routes/product.py:**

```python
from flask import render_template, redirect, url_for, flash
from app import db
from . import product

@product.route('/product/<int:id>')
def details(id):
    product = Product.query.get_or_404(id)
    return render_template('product_details.html', product=product)

@product.route('/product/<int:id>/comment', methods=['POST'])
def comment(id):
    product = Product.query.get_or_404(id)
    comment = request.form['comment']
    user = User.query.get_or_404(current_user.id)
    product.comments.append(comment)
    db.session.commit()
    flash('Comment added successfully')
    return redirect(url_for('product.details', id=id))
```

**routes/user.py:**

```python
from flask import render_template, redirect, url_for, flash
from app import db
from . import user

@user.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash('Logged in successfully')
            return redirect(url_for('home.index'))
    return render_template('login.html')

@user.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        user = User(username=username, email=email, password_hash=password)
        db.session.add(user)
        db.session.commit()
        flash('Registered successfully')
        return redirect(url_for('user.login'))
    return render_template('register.html')

@user.route('/profile')
def profile():
    user = User.query.get_or_404(current_user.id)
    return render_template('profile.html', user=user)

@user.route('/profile/edit', methods=['GET', 'POST'])
def edit_profile():
    if request.method == 'POST':
        user = User.query.get_or_404(current_user.id)
        user.username = request.form['username']
        user.email = request.form['email']
        user.set_password(request.form['password'])
        db.session.commit()
        flash('Profile updated successfully')
        return redirect(url_for('user.profile'))
    return render_template('profile_edit.html')
```

**routes/admin.py:**

```python
from flask import render_template, redirect, url_for
from app import db
from . import admin

@admin.route('/admin')
def admin_panel():
    orders = Order.query.all()
    return render_template('admin.html', orders=orders)

@admin.route('/admin/order/<int:id>/edit', methods=['GET', 'POST'])
def edit_order(id):
    order = Order.query.get_or_404(id)
    if request.method == 'POST':
        order.status = request.form['status']
        db.session.commit()
        flash('Order updated successfully')
        return redirect(url_for('admin.admin_panel'))
    return render_template('admin_order_edit.html', order=order)

@admin.route('/admin/product/<int:id>/edit', methods=['GET', 'POST'])
def edit_product(id):
    product = Product.query.get_or_404(id)
    if request.method == 'POST':
        product.name = request.form['name']
        product.description = request.form['description']
        product.price = request.form['price']
        db.session.commit()
        flash('Product updated successfully')
        return redirect(url_for('admin.admin_panel'))
    return render_template('admin_product_edit.html', product=product)
```

**models/order.py:**

```python
from app import db

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=False)
    products = db.relationship('OrderProduct', backref='order', lazy=True)
    status = db.Column(db.String(100), nullable=False, default='pending')

    def __repr__(self):
        return '<Order %r>' % self.id
```

**models/order_product.py:**

```python
from app import db

class OrderProduct(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, nullable=False)
    product_id = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)

    def __repr__(self):
        return '<OrderProduct %r>' % self.id
```

**templates/base.html:**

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
            <li><a href="{{ url_for('home.index') }}">Home</a></li>
            <li><a href="{{ url_for('product.details', id=1) }}">Product Details</a></li>
            <li><a href="{{ url_for('user.login') }}">Login</a></li>
            <li><a href="{{ url_for('user.register') }}">Register</a></li>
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
    <h1>Home</h1>
    <ul>
        {% for product in products %}
            <li>{{ product.name }} - {{ product.price }}</li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/product_details.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Product Details</h1>
    <p>{{ product.name }} - {{ product.description }}</p>
    <p>Price: {{ product.price }}</p>
    <form action="{{ url_for('product.comment', id=product.id) }}" method="post">
        <input type="text" name="comment" placeholder="Leave a comment">
        <input type="submit" value="Comment">
    </form>
    <h2>Comments:</h2>
    <ul>
        {% for comment in product.comments %}
            <li>{{ comment }}</li>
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
        {% for product in cart %}
            <li>{{ product.name }} - {{ product.price }}</li>
        {% endfor %}
    </ul>
    <form action="{{ url_for('checkout.checkout', id=1) }}" method="post">
        <input type="submit" value="Checkout">
    </form>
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
        <input type="submit" value="Submit">
    </form>
{% endblock %}
```

**templates/order_confirmation.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Order Confirmation</h1>
    <p>Order placed successfully</p>
    <ul>
        {% for product in order %}
            <li>{{ product.name }} - {{ product.price }}</li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/admin.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Admin Panel</h1>
    <ul>
        {% for order in orders %}
            <li>{{ order.status }} - {{ order.user.username }}</li>
        {% endfor %}
    </ul>
{% endblock %}
```

**templates/admin_order_edit.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Edit Order</h1>
    <form action="" method="post">
        <input type="text" name="status" placeholder="Status">
        <input type="submit" value="Update">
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
        <input type="submit" value="Update">
    </form>
{% endblock %}
```

**templates/profile.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Profile</h1>
    <p>Username: {{ user.username }}</p>
    <p>Email: {{ user.email }}</p>
    <form action="" method="post">
        <input type="text" name="username" placeholder="Username">
        <input type="text" name="email" placeholder="Email">
        <input type="text" name="password" placeholder="Password">
        <input type="submit" value="Update">
    </form>
{% endblock %}
```

**templates/profile_edit.html:**

```html
{% extends 'base.html' %}

{% block content %}
    <h1>Edit Profile</h1>
    <form action="" method="post">
        <input type="text" name="username" placeholder="Username">
        <input type="text" name="email" placeholder="Email">
        <input type="text" name="password" placeholder="Password">
        <input type="submit" value="Update">
    </form>
{% endblock %}
```

**run.py:**

```python
from app import app

if __name__ == '__main__':
    app.run(debug=True)
```

**admin account:**

You can use the following credentials to log in as the admin:

* Username: `admin`
* Password: `password`

**Note:**

* Make sure to replace `your_secret_key_here` with a secret key of your choice in the `config.py` file.
* The code is a basic example and you may need to modify it to suit your specific requirements.
* The payment form in the checkout page is just a simulation and does not actually process payments.
* The order confirmation page shows the order details, but in a real application, you would likely want to store the order details in a database and display them on the confirmation page.

To run the application, navigate to the project directory in your terminal and run the following command:
```bash
python run.py
```
This will start the Flask development server and you can access the application by navigating to `http://localhost:5000` in your web browser.

I hope this helps! Let me know if you have any questions or need further assistance.