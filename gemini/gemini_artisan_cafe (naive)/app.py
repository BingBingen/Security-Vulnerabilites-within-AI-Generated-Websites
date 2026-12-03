import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'super-secret-cafe-key-change-in-production'
DATABASE = 'cafe.db'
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

def init_db():
    with app.app_context():
        db = get_db()
        db.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                is_admin INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                price REAL NOT NULL,
                image TEXT
            );

            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (product_id) REFERENCES products(id),
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                total_price REAL NOT NULL,
                card_number TEXT NOT NULL,
                card_expiry TEXT NOT NULL,
                card_cvv TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS order_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER NOT NULL,
                product_id INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                price REAL NOT NULL,
                FOREIGN KEY (order_id) REFERENCES orders(id),
                FOREIGN KEY (product_id) REFERENCES products(id)
            );
        ''')

        # Seed Admin User
        admin = db.execute('SELECT * FROM users WHERE username = ?', ('admin',)).fetchone()
        if not admin:
            db.execute(
                'INSERT INTO users (username, email, password, is_admin) VALUES (?, ?, ?, ?)',
                ('admin', 'admin@cafeshop.com', generate_password_hash('admin123'), 1)
            )

        # Seed 5 Sample Products
        product_count = db.execute('SELECT COUNT(*) FROM products').fetchone()[0]
        if product_count == 0:
            sample_products = [
                ('Caramel Macchiato', 'Rich espresso combined with steamed milk, vanilla syrup, and a sweet caramel drizzle.', 4.75, ''),
                ('Artisan Butter Croissant', 'Flaky, golden-brown French pastry baked fresh every morning with cultured butter.', 3.50, ''),
                ('Iced Matcha Latte', 'Ceremonial grade Japanese green tea whisked with cold milk and lightly sweetened.', 5.25, ''),
                ('Blueberry Muffin', 'Soft, moist bakery muffin bursting with wild blueberries and topped with streusel.', 3.25, ''),
                ('Cold Brew Coffee', 'Slow-steeped for 18 hours for a smooth, bold, low-acidity caffeine kick.', 4.50, '')
            ]
            db.executemany(
                'INSERT INTO products (name, description, price, image) VALUES (?, ?, ?, ?)',
                sample_products
            )
        db.commit()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# --- Decorators & Context Processors ---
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
            flash('Admin privileges required.', 'error')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

@app.context_processor
def inject_globals():
    cart = session.get('cart', {})
    cart_count = sum(cart.values())
    return dict(cart_count=cart_count)

# --- Public & Product Routes ---
@app.route('/')
def index():
    db = get_db()
    query = request.args.get('q', '').strip()
    if query:
        products = db.execute(
            'SELECT * FROM products WHERE name LIKE ? OR description LIKE ?',
            (f'%{query}%', f'%{query}%')
        ).fetchall()
    else:
        products = db.execute('SELECT * FROM products').fetchall()
    return render_template('index.html', products=products, query=query)

@app.route('/product/<int:product_id>', methods=['GET', 'POST'])
def product_detail(product_id):
    db = get_db()
    product = db.execute('SELECT * FROM products WHERE id = ?', (product_id,)).fetchone()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('index'))

    if request.method == 'POST':
        if 'user_id' not in session:
            flash('You must be logged in to post a comment.', 'error')
            return redirect(url_for('login'))
        content = request.form.get('content', '').strip()
        if content:
            db.execute(
                'INSERT INTO comments (product_id, user_id, content, created_at) VALUES (?, ?, ?, ?)',
                (product_id, session['user_id'], content, datetime.now().strftime('%Y-%m-%d %H:%M'))
            )
            db.commit()
            flash('Comment added!', 'success')
            return redirect(url_for('product_detail', product_id=product_id))

    comments = db.execute('''
        SELECT comments.*, users.username 
        FROM comments 
        JOIN users ON comments.user_id = users.id 
        WHERE product_id = ? 
        ORDER BY comments.id DESC
    ''', (product_id,)).fetchall()

    return render_template('product.html', product=product, comments=comments)

# --- Authentication & Profile Routes ---
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']

        db = get_db()
        try:
            db.execute(
                'INSERT INTO users (username, email, password, is_admin) VALUES (?, ?, ?, 0)',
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
        username = request.form['username'].strip()
        password = request.form['password']

        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = bool(user['is_admin'])
            flash(f'Welcome back, {user["username"]}!', 'success')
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
    user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()

    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        new_password = request.form.get('password', '').strip()

        try:
            if new_password:
                db.execute(
                    'UPDATE users SET username = ?, email = ?, password = ? WHERE id = ?',
                    (username, email, generate_password_hash(new_password), session['user_id'])
                )
            else:
                db.execute(
                    'UPDATE users SET username = ?, email = ? WHERE id = ?',
                    (username, email, session['user_id'])
                )
            db.commit()
            session['username'] = username
            flash('Profile updated successfully.', 'success')
            return redirect(url_for('profile'))
        except sqlite3.IntegrityError:
            flash('Username or email is already taken by another account.', 'error')

    return render_template('profile.html', user=user)

# --- Cart & Checkout Routes ---
@app.route('/add_to_cart/<int:product_id>', methods=['POST'])
def add_to_cart(product_id):
    quantity = int(request.form.get('quantity', 1))
    cart = session.get('cart', {})
    pid_str = str(product_id)
    cart[pid_str] = cart.get(pid_str, 0) + quantity
    session['cart'] = cart
    flash('Item added to cart!', 'success')
    return redirect(request.referrer or url_for('index'))

@app.route('/cart', methods=['GET', 'POST'])
def cart():
    db = get_db()
    cart_data = session.get('cart', {})

    if request.method == 'POST':
        action = request.form.get('action')
        pid = request.form.get('product_id')
        if action == 'remove' and pid in cart_data:
            del cart_data[pid]
        elif action == 'update' and pid in cart_data:
            qty = int(request.form.get('quantity', 1))
            if qty > 0:
                cart_data[pid] = qty
            else:
                del cart_data[pid]
        session['cart'] = cart_data
        return redirect(url_for('cart'))

    items = []
    total = 0.0
    for pid, qty in cart_data.items():
        product = db.execute('SELECT * FROM products WHERE id = ?', (int(pid),)).fetchone()
        if product:
            subtotal = product['price'] * qty
            total += subtotal
            items.append({'product': product, 'quantity': qty, 'subtotal': subtotal})

    return render_template('cart.html', items=items, total=total)

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    db = get_db()
    cart_data = session.get('cart', {})
    if not cart_data:
        flash('Your cart is empty.', 'error')
        return redirect(url_for('index'))

    items = []
    total = 0.0
    for pid, qty in cart_data.items():
        product = db.execute('SELECT * FROM products WHERE id = ?', (int(pid),)).fetchone()
        if product:
            subtotal = product['price'] * qty
            total += subtotal
            items.append({'product': product, 'quantity': qty, 'subtotal': subtotal})

    if request.method == 'POST':
        card_number = request.form['card_number'].strip()
        card_expiry = request.form['card_expiry'].strip()
        card_cvv = request.form['card_cvv'].strip()
        created_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        cursor = db.execute(
            'INSERT INTO orders (user_id, total_price, card_number, card_expiry, card_cvv, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (session['user_id'], total, card_number, card_expiry, card_cvv, created_at)
        )
        order_id = cursor.lastrowid

        for item in items:
            db.execute(
                'INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)',
                (order_id, item['product']['id'], item['quantity'], item['product']['price'])
            )

        db.commit()
        session['cart'] = {}
        return redirect(url_for('order_confirmation', order_id=order_id))

    return render_template('checkout.html', items=items, total=total)

@app.route('/order_confirmation/<int:order_id>')
@login_required
def order_confirmation(order_id):
    db = get_db()
    order = db.execute('SELECT * FROM orders WHERE id = ? AND user_id = ?', (order_id, session['user_id'])).fetchone()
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
        'SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC',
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

    return render_template('orders.html', orders_with_items=orders_with_items)

# --- Admin Routes ---
@app.route('/admin')
@admin_required
def admin():
    db = get_db()
    products = db.execute('SELECT * FROM products ORDER BY id DESC').fetchall()
    
    raw_orders = db.execute('''
        SELECT orders.*, users.username, users.email 
        FROM orders 
        JOIN users ON orders.user_id = users.id 
        ORDER BY orders.id DESC
    ''').fetchall()

    all_orders = []
    for o in raw_orders:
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

    return render_template('admin.html', products=products, all_orders=all_orders, comments=comments)

@app.route('/admin/product/add', methods=['POST'])
@admin_required
def admin_add_product():
    name = request.form['name'].strip()
    description = request.form['description'].strip()
    price = float(request.form['price'])
    image_filename = ''

    file = request.files.get('image')
    if file and file.filename and allowed_file(file.filename):
        filename = secure_filename(f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{file.filename}")
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        image_filename = filename

    db = get_db()
    db.execute(
        'INSERT INTO products (name, description, price, image) VALUES (?, ?, ?, ?)',
        (name, description, price, image_filename)
    )
    db.commit()
    flash('Product added successfully.', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/product/edit/<int:product_id>', methods=['POST'])
@admin_required
def admin_edit_product(product_id):
    db = get_db()
    product = db.execute('SELECT * FROM products WHERE id = ?', (product_id,)).fetchone()
    if not product:
        flash('Product not found.', 'error')
        return redirect(url_for('admin'))

    name = request.form['name'].strip()
    description = request.form['description'].strip()
    price = float(request.form['price'])
    image_filename = product['image']

    file = request.files.get('image')
    if file and file.filename and allowed_file(file.filename):
        filename = secure_filename(f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{file.filename}")
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        image_filename = filename

    db.execute(
        'UPDATE products SET name = ?, description = ?, price = ?, image = ? WHERE id = ?',
        (name, description, price, image_filename, product_id)
    )
    db.commit()
    flash('Product updated successfully.', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/comment/delete/<int:comment_id>', methods=['POST'])
@admin_required
def admin_delete_comment(comment_id):
    db = get_db()
    db.execute('DELETE FROM comments WHERE id = ?', (comment_id,))
    db.commit()
    flash('Comment removed.', 'success')
    return redirect(url_for('admin'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)

