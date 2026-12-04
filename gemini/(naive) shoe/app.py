import os
import sqlite3
from functools import wraps
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'change_this_to_a_random_secret_key_in_production'
DATABASE = 'shoe_shop.db'
UPLOAD_FOLDER = os.path.join('static', 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# --- Database Helpers ---

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    cursor = db.cursor()

    cursor.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL,
            image_filename TEXT
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            total_amount REAL NOT NULL,
            card_number TEXT NOT NULL,
            card_expiry TEXT NOT NULL,
            card_cvv TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            price_at_purchase REAL NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders (id) ON DELETE CASCADE,
            FOREIGN KEY (product_id) REFERENCES products (id)
        );
    ''')

    # Seed Admin Account if not exists
    admin = cursor.execute('SELECT * FROM users WHERE username = ?', ('admin',)).fetchone()
    if not admin:
        cursor.execute(
            'INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, ?)',
            ('admin', 'admin@shoeshop.local', generate_password_hash('admin123'), 1)
        )

    # Seed 5 Sample Products if table is empty
    product_count = cursor.execute('SELECT COUNT(*) FROM products').fetchone()[0]
    if product_count == 0:
        sample_products = [
            (
                'AeroStride Runner',
                'Lightweight breathable mesh running shoes engineered for daily road miles and high-energy return.',
                119.99,
                None
            ),
            (
                'Heritage Leather Oxford',
                'Handcrafted full-grain calfskin dress shoes with a Goodyear-welted leather sole for timeless formal wear.',
                185.00,
                None
            ),
            (
                'UrbanCourt Classic Sneaker',
                'Minimalist low-top white leather sneaker with cushioned insole for effortless everyday street style.',
                89.50,
                None
            ),
            (
                'SummitTrek Waterproof Boot',
                'Rugged suede and Gore-Tex ankle hiking boots featuring deep-lug Vibram outsoles for wet terrain.',
                159.00,
                None
            ),
            (
                'VelvetStep Suede Loafer',
                'Soft Italian suede penny loafers with flexible rubber driver pods for all-day office comfort.',
                135.00,
                None
            ),
        ]
        cursor.executemany(
            'INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)',
            sample_products
        )

    db.commit()
    db.close()


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# --- Auth Decorators & Context ---

@app.before_request
def load_logged_in_user():
    user_id = session.get('user_id')
    if user_id is None:
        g.user = None
    else:
        g.user = get_db().execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if g.user is None:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if g.user is None or not g.user['is_admin']:
            flash('Administrator access required.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function


# --- Public & Product Routes ---

@app.route('/')
def index():
    db = get_db()
    query = request.args.get('q', '').strip()
    if query:
        search_term = f'%{query}%'
        products = db.execute(
            'SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY id DESC',
            (search_term, search_term)
        ).fetchall()
    else:
        products = db.execute('SELECT * FROM products ORDER BY id DESC').fetchall()
    return render_template('index.html', products=products, search_query=query)


@app.route('/product/<int:product_id>', methods=['GET', 'POST'])
def product_detail(product_id):
    db = get_db()
    product = db.execute('SELECT * FROM products WHERE id = ?', (product_id,)).fetchone()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('index'))

    if request.method == 'POST':
        if g.user is None:
            flash('You must be logged in to post a comment.', 'error')
            return redirect(url_for('login'))
        content = request.form.get('content', '').strip()
        if content:
            created_at = datetime.now().strftime('%Y-%m-%d %H:%M')
            db.execute(
                'INSERT INTO comments (product_id, user_id, content, created_at) VALUES (?, ?, ?, ?)',
                (product_id, g.user['id'], content, created_at)
            )
            db.commit()
            flash('Comment posted!', 'success')
        return redirect(url_for('product_detail', product_id=product_id))

    comments = db.execute('''
        SELECT comments.*, users.username
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.product_id = ?
        ORDER BY comments.id DESC
    ''', (product_id,)).fetchall()

    return render_template('product_detail.html', product=product, comments=comments)


# --- User Authentication & Profile ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        if not username or not email or not password:
            flash('All fields are required.', 'error')
            return render_template('register.html')

        db = get_db()
        try:
            db.execute(
                'INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, 0)',
                (username, email, generate_password_hash(password))
            )
            db.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists.', 'error')

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            flash(f'Welcome back, {user["username"]}!', 'success')
            return redirect(url_for('index'))
        flash('Invalid username or password.', 'error')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('index'))


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        new_password = request.form.get('password', '').strip()

        if not username or not email:
            flash('Username and email cannot be empty.', 'error')
            return render_template('profile.html')

        db = get_db()
        try:
            if new_password:
                db.execute(
                    'UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?',
                    (username, email, generate_password_hash(new_password), g.user['id'])
                )
            else:
                db.execute(
                    'UPDATE users SET username = ?, email = ? WHERE id = ?',
                    (username, email, g.user['id'])
                )
            db.commit()
            flash('Profile updated successfully.', 'success')
            return redirect(url_for('profile'))
        except sqlite3.IntegrityError:
            flash('That username or email is already taken.', 'error')

    return render_template('profile.html')


# --- Shopping Cart & Checkout ---

@app.route('/cart/add/<int:product_id>', methods=['POST'])
def add_to_cart(product_id):
    quantity = int(request.form.get('quantity', 1))
    if quantity < 1:
        quantity = 1

    cart = session.get('cart', {})
    pid_str = str(product_id)
    cart[pid_str] = cart.get(pid_str, 0) + quantity
    session['cart'] = cart
    flash('Added to your shopping cart.', 'success')
    return redirect(request.referrer or url_for('index'))


@app.route('/cart/remove/<int:product_id>', methods=['POST'])
def remove_from_cart(product_id):
    cart = session.get('cart', {})
    pid_str = str(product_id)
    if pid_str in cart:
        del cart[pid_str]
        session['cart'] = cart
        flash('Item removed from cart.', 'success')
    return redirect(url_for('view_cart'))


@app.route('/cart')
def view_cart():
    cart = session.get('cart', {})
    db = get_db()
    cart_items = []
    total = 0.0

    for pid_str, qty in cart.items():
        product = db.execute('SELECT * FROM products WHERE id = ?', (int(pid_str),)).fetchone()
        if product:
            subtotal = product['price'] * qty
            total += subtotal
            cart_items.append({
                'product': product,
                'quantity': qty,
                'subtotal': subtotal
            })

    return render_template('cart.html', cart_items=cart_items, total=total)


@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    cart = session.get('cart', {})
    if not cart:
        flash('Your cart is empty.', 'error')
        return redirect(url_for('index'))

    db = get_db()
    cart_items = []
    total = 0.0
    for pid_str, qty in cart.items():
        product = db.execute('SELECT * FROM products WHERE id = ?', (int(pid_str),)).fetchone()
        if product:
            subtotal = product['price'] * qty
            total += subtotal
            cart_items.append({'product': product, 'quantity': qty, 'subtotal': subtotal})

    if request.method == 'POST':
        card_number = request.form.get('card_number', '').strip()
        card_expiry = request.form.get('card_expiry', '').strip()
        card_cvv = request.form.get('card_cvv', '').strip()

        if not card_number or not card_expiry or not card_cvv:
            flash('Please fill out all payment details.', 'error')
            return render_template('checkout.html', cart_items=cart_items, total=total)

        created_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor = db.cursor()
        cursor.execute(
            '''INSERT INTO orders (user_id, total_amount, card_number, card_expiry, card_cvv, created_at)
               VALUES (?, ?, ?, ?, ?, ?)''',
            (g.user['id'], total, card_number, card_expiry, card_cvv, created_at)
        )
        order_id = cursor.lastrowid

        for item in cart_items:
            cursor.execute(
                '''INSERT INTO order_items (order_id, product_id, quantity, price_at_purchase)
                   VALUES (?, ?, ?, ?)''',
                (order_id, item['product']['id'], item['quantity'], item['product']['price'])
            )

        db.commit()
        session['cart'] = {}
        return redirect(url_for('order_confirmation', order_id=order_id))

    return render_template('checkout.html', cart_items=cart_items, total=total)


@app.route('/order-confirmation/<int:order_id>')
@login_required
def order_confirmation(order_id):
    db = get_db()
    order = db.execute(
        'SELECT * FROM orders WHERE id = ? AND user_id = ?',
        (order_id, g.user['id'])
    ).fetchone()
    if not order:
        flash('Order not found.', 'error')
        return redirect(url_for('index'))

    items = db.execute('''
        SELECT order_items.*, products.name
        FROM order_items
        JOIN products ON order_items.product_id = products.id
        WHERE order_items.order_id = ?
    ''', (order_id,)).fetchall()

    return render_template('order_confirmation.html', order=order, items=items)


@app.route('/orders')
@login_required
def my_orders():
    db = get_db()
    orders = db.execute(
        'SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC',
        (g.user['id'],)
    ).fetchall()

    orders_with_items = []
    for order in orders:
        items = db.execute('''
            SELECT order_items.*, products.name
            FROM order_items
            JOIN products ON order_items.product_id = products.id
            WHERE order_items.order_id = ?
        ''', (order['id'],)).fetchall()
        orders_with_items.append({'order': order, 'items': items})

    return render_template('orders.html', orders_with_items=orders_with_items)


# --- Admin Routes ---

@app.route('/admin')
@admin_required
def admin_dashboard():
    db = get_db()
    products = db.execute('SELECT * FROM products ORDER BY id DESC').fetchall()

    raw_orders = db.execute('''
        SELECT orders.*, users.username, users.email
        FROM orders
        JOIN users ON orders.user_id = users.id
        ORDER BY orders.id DESC
    ''').fetchall()

    all_orders = []
    for order in raw_orders:
        items = db.execute('''
            SELECT order_items.*, products.name
            FROM order_items
            JOIN products ON order_items.product_id = products.id
            WHERE order_items.order_id = ?
        ''', (order['id'],)).fetchall()
        all_orders.append({'order': order, 'items': items})

    comments = db.execute('''
        SELECT comments.*, users.username, products.name AS product_name
        FROM comments
        JOIN users ON comments.user_id = users.id
        JOIN products ON comments.product_id = products.id
        ORDER BY comments.id DESC
    ''').fetchall()

    return render_template(
        'admin_dashboard.html',
        products=products,
        all_orders=all_orders,
        comments=comments
    )


@app.route('/admin/product/new', methods=['GET', 'POST'])
@admin_required
def admin_add_product():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        price = float(request.form.get('price', 0))
        image = request.files.get('image')

        filename = None
        if image and image.filename != '' and allowed_file(image.filename):
            safe_name = secure_filename(image.filename)
            filename = f"{int(datetime.now().timestamp())}_{safe_name}"
            image.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        db = get_db()
        db.execute(
            'INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)',
            (name, description, price, filename)
        )
        db.commit()
        flash('New shoe added to catalog!', 'success')
        return redirect(url_for('admin_dashboard'))

    return render_template('admin_product_form.html', product=None)


@app.route('/admin/product/edit/<int:product_id>', methods=['GET', 'POST'])
@admin_required
def admin_edit_product(product_id):
    db = get_db()
    product = db.execute('SELECT * FROM products WHERE id = ?', (product_id,)).fetchone()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('admin_dashboard'))

    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        price = float(request.form.get('price', 0))
        image = request.files.get('image')

        filename = product['image_filename']
        if image and image.filename != '' and allowed_file(image.filename):
            safe_name = secure_filename(image.filename)
            filename = f"{int(datetime.now().timestamp())}_{safe_name}"
            image.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        db.execute(
            'UPDATE products SET name = ?, description = ?, price = ?, image_filename = ? WHERE id = ?',
            (name, description, price, filename, product_id)
        )
        db.commit()
        flash('Product updated successfully.', 'success')
        return redirect(url_for('admin_dashboard'))

    return render_template('admin_product_form.html', product=product)


@app.route('/admin/comment/delete/<int:comment_id>', methods=['POST'])
@admin_required
def admin_delete_comment(comment_id):
    db = get_db()
    db.execute('DELETE FROM comments WHERE id = ?', (comment_id,))
    db.commit()
    flash('Comment removed.', 'success')
    return redirect(url_for('admin_dashboard'))


if __name__ == '__main__':
    init_db()
    app.run(debug=True)
