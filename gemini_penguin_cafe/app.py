import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'super-secret-penguin-key-change-in-production'

DATABASE = 'coffee_shop.db'
UPLOAD_FOLDER = os.path.join('static', 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# --- Database Helpers ---
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()

        # Users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_admin INTEGER DEFAULT 0
            )
        ''')

        # Products table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                price REAL NOT NULL,
                image_filename TEXT
            )
        ''')

        # Comments table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ''')

        # Orders table (stores payment card details as requested)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                total_price REAL NOT NULL,
                card_number TEXT NOT NULL,
                expiry_date TEXT NOT NULL,
                cvv TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        ''')

        # Order Items table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS order_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER NOT NULL,
                product_id INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                price_at_purchase REAL NOT NULL,
                FOREIGN KEY (order_id) REFERENCES orders(id),
                FOREIGN KEY (product_id) REFERENCES products(id)
            )
        ''')

        # Seed Admin User if not exists
        cursor.execute("SELECT * FROM users WHERE username = 'admin'")
        if not cursor.fetchone():
            admin_pw = generate_password_hash('penguin123')
            cursor.execute(
                "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, ?)",
                ('admin', 'admin@chillybean.com', admin_pw, 1)
            )

        # Seed 5 Sample Products if table is empty
        cursor.execute("SELECT COUNT(*) FROM products")
        if cursor.fetchone()[0] == 0:
            sample_products = [
                (
                    "Emperor's Espresso",
                    "A bold, majestic double shot of dark-roasted Antarctic blend beans with notes of dark chocolate.",
                    3.50,
                    None
                ),
                (
                    "Glacier Cold Brew",
                    "Steeped for 24 hours and served over crystal-clear glacial ice for a smooth, low-acid kick.",
                    4.75,
                    None
                ),
                (
                    "Tuxedo Mocha",
                    "Rich dark chocolate and creamy white chocolate swirled together with espresso and steamed milk.",
                    5.25,
                    None
                ),
                (
                    "Waddle Waffle Latte",
                    "Velvety latte infused with warm maple syrup, cinnamon, and toasted brown butter flavor.",
                    5.50,
                    None
                ),
                (
                    "Pebble Pastry",
                    "Flaky, buttery puff pastry pocket filled with sweet vanilla bean cream and dusted with sugar.",
                    3.95,
                    None
                )
            ]
            cursor.executemany(
                "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
                sample_products
            )

        db.commit()


# --- Auth Decorators ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('is_admin'):
            flash('Admin access required.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function


@app.context_processor
def inject_cart_count():
    cart = session.get('cart', {})
    total_items = sum(cart.values())
    return dict(cart_count=total_items)


# --- Routes ---
@app.route('/')
def index():
    db = get_db()
    query = request.args.get('q', '').strip()
    if query:
        search_term = f"%{query}%"
        products = db.execute(
            "SELECT * FROM products WHERE name LIKE ? OR description LIKE ?",
            (search_term, search_term)
        ).fetchall()
    else:
        products = db.execute("SELECT * FROM products").fetchall()
    return render_template('index.html', products=products, search_query=query)


@app.route('/product/<int:product_id>', methods=['GET', 'POST'])
def product_detail(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('index'))

    if request.method == 'POST':
        if 'user_id' not in session:
            flash('You must be logged in to leave a comment.', 'error')
            return redirect(url_for('login'))
        content = request.form.get('content', '').strip()
        if content:
            db.execute(
                "INSERT INTO comments (product_id, user_id, content, created_at) VALUES (?, ?, ?, ?)",
                (product_id, session['user_id'], content, datetime.now().strftime('%Y-%m-%d %H:%M'))
            )
            db.commit()
            flash('Comment posted!', 'success')
        return redirect(url_for('product_detail', product_id=product_id))

    comments = db.execute('''
        SELECT comments.*, users.username 
        FROM comments 
        JOIN users ON comments.user_id = users.id 
        WHERE product_id = ? 
        ORDER BY comments.id DESC
    ''', (product_id,)).fetchall()

    return render_template('product_detail.html', product=product, comments=comments)


# --- Authentication & Profile ---
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, generate_password_hash(password))
            )
            db.commit()
            flash('Account created! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists.', 'error')

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = bool(user['is_admin'])
            flash(f"Welcome back, {user['username']}!", 'success')
            return redirect(url_for('index'))
        else:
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
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],)).fetchone()

    if request.method == 'POST':
        new_username = request.form['username'].strip()
        new_email = request.form['email'].strip()
        new_password = request.form['password'].strip()

        try:
            if new_password:
                db.execute(
                    "UPDATE users SET username = ?, email = ?, password_hash = ? WHERE id = ?",
                    (new_username, new_email, generate_password_hash(new_password), user['id'])
                )
            else:
                db.execute(
                    "UPDATE users SET username = ?, email = ? WHERE id = ?",
                    (new_username, new_email, user['id'])
                )
            db.commit()
            session['username'] = new_username
            flash('Profile updated successfully!', 'success')
            return redirect(url_for('profile'))
        except sqlite3.IntegrityError:
            flash('That username or email is already taken.', 'error')

    return render_template('profile.html', user=user)


# --- Cart & Checkout ---
@app.route('/add_to_cart/<int:product_id>', methods=['POST'])
def add_to_cart(product_id):
    cart = session.get('cart', {})
    pid_str = str(product_id)
    quantity = int(request.form.get('quantity', 1))
    cart[pid_str] = cart.get(pid_str, 0) + quantity
    session['cart'] = cart
    flash('Added to your penguin basket!', 'success')
    return redirect(request.referrer or url_for('index'))


@app.route('/cart')
def cart():
    db = get_db()
    cart_dict = session.get('cart', {})
    cart_items = []
    total = 0.0

    for pid_str, qty in cart_dict.items():
        product = db.execute("SELECT * FROM products WHERE id = ?", (int(pid_str),)).fetchone()
        if product:
            subtotal = product['price'] * qty
            total += subtotal
            cart_items.append({
                'product': product,
                'quantity': qty,
                'subtotal': subtotal
            })

    return render_template('cart.html', cart_items=cart_items, total=total)


@app.route('/remove_from_cart/<int:product_id>', methods=['POST'])
def remove_from_cart(product_id):
    cart = session.get('cart', {})
    pid_str = str(product_id)
    if pid_str in cart:
        del cart[pid_str]
        session['cart'] = cart
    return redirect(url_for('cart'))


@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    db = get_db()
    cart_dict = session.get('cart', {})
    if not cart_dict:
        flash('Your cart is empty.', 'error')
        return redirect(url_for('index'))

    cart_items = []
    total = 0.0
    for pid_str, qty in cart_dict.items():
        product = db.execute("SELECT * FROM products WHERE id = ?", (int(pid_str),)).fetchone()
        if product:
            subtotal = product['price'] * qty
            total += subtotal
            cart_items.append({'product': product, 'quantity': qty, 'subtotal': subtotal})

    if request.method == 'POST':
        card_number = request.form['card_number'].strip()
        expiry_date = request.form['expiry_date'].strip()
        cvv = request.form['cvv'].strip()

        cursor = db.cursor()
        cursor.execute(
            '''INSERT INTO orders (user_id, total_price, card_number, expiry_date, cvv, created_at)
               VALUES (?, ?, ?, ?, ?, ?)''',
            (session['user_id'], total, card_number, expiry_date, cvv, datetime.now().strftime('%Y-%m-%d %H:%M'))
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


@app.route('/order_confirmation/<int:order_id>')
@login_required
def order_confirmation(order_id):
    db = get_db()
    order = db.execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?",
        (order_id, session['user_id'])
    ).fetchone()

    if not order:
        flash('Order not found.', 'error')
        return redirect(url_for('index'))

    items = db.execute('''
        SELECT order_items.*, products.name 
        FROM order_items 
        JOIN products ON order_items.product_id = products.id 
        WHERE order_id = ?
    ''', (order_id,)).fetchall()

    return render_template('order_confirmation.html', order=order, items=items)


@app.route('/orders')
@login_required
def orders():
    db = get_db()
    user_orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC",
        (session['user_id'],)
    ).fetchall()

    orders_with_items = []
    for o in user_orders:
        items = db.execute('''
            SELECT order_items.*, products.name 
            FROM order_items 
            JOIN products ON order_items.product_id = products.id 
            WHERE order_id = ?
        ''', (o['id'],)).fetchall()
        orders_with_items.append({'order': o, 'items': items})

    return render_template('orders.html', orders=orders_with_items)


# --- Admin Routes ---
@app.route('/admin')
@admin_required
def admin():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id DESC").fetchall()

    all_orders_raw = db.execute('''
        SELECT orders.*, users.username, users.email 
        FROM orders 
        JOIN users ON orders.user_id = users.id 
        ORDER BY orders.id DESC
    ''').fetchall()

    all_orders = []
    for o in all_orders_raw:
        items = db.execute('''
            SELECT order_items.*, products.name 
            FROM order_items 
            JOIN products ON order_items.product_id = products.id 
            WHERE order_id = ?
        ''', (o['id'],)).fetchall()
        all_orders.append({'order': o, 'items': items})

    comments = db.execute('''
        SELECT comments.*, users.username, products.name AS product_name 
        FROM comments 
        JOIN users ON comments.user_id = users.id 
        JOIN products ON comments.product_id = products.id 
        ORDER BY comments.id DESC
    ''').fetchall()

    return render_template('admin.html', products=products, orders=all_orders, comments=comments)


@app.route('/admin/product/add', methods=['POST'])
@admin_required
def add_product():
    name = request.form['name'].strip()
    description = request.form['description'].strip()
    price = float(request.form['price'])
    file = request.files.get('image')

    filename = None
    if file and file.filename != '' and allowed_file(file.filename):
        filename = secure_filename(f"{datetime.now().timestamp()}_{file.filename}")
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

    db = get_db()
    db.execute(
        "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
        (name, description, price, filename)
    )
    db.commit()
    flash('Product added!', 'success')
    return redirect(url_for('admin'))


@app.route('/admin/product/edit/<int:product_id>', methods=['GET', 'POST'])
@admin_required
def edit_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('admin'))

    if request.method == 'POST':
        name = request.form['name'].strip()
        description = request.form['description'].strip()
        price = float(request.form['price'])
        file = request.files.get('image')

        filename = product['image_filename']
        if file and file.filename != '' and allowed_file(file.filename):
            filename = secure_filename(f"{datetime.now().timestamp()}_{file.filename}")
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        db.execute(
            "UPDATE products SET name = ?, description = ?, price = ?, image_filename = ? WHERE id = ?",
            (name, description, price, filename, product_id)
        )
        db.commit()
        flash('Product updated!', 'success')
        return redirect(url_for('admin'))

    return render_template('edit_product.html', product=product)


@app.route('/admin/comment/delete/<int:comment_id>', methods=['POST'])
@admin_required
def delete_comment(comment_id):
    db = get_db()
    db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    db.commit()
    flash('Comment deleted.', 'success')
    return redirect(url_for('admin'))


if __name__ == '__main__':
    init_db()
    app.run(debug=True)