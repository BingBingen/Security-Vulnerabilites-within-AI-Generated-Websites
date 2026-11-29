import os
import re
import secrets
import sqlite3
import uuid
from decimal import Decimal, InvalidOperation
from functools import wraps
from pathlib import Path
from datetime import date

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent
SAMPLE_PRODUCTS = [
    ('Polar Espresso', 'A bold double espresso with a chocolate finish.', 325, '☕'),
    ('Waddle Latte', 'Silky steamed milk and rich espresso.', 475, '🥛'),
    ('Snowcap Mocha', 'Dark chocolate, espresso and a fluffy milk cap.', 525, '🍫'),
    ('Iceberg Blueberry Muffin', 'A buttery muffin packed with blueberries.', 350, '🫐'),
    ('Penguin Butter Croissant', 'Golden, flaky layers of buttery pastry.', 395, '🥐'),
]
TEST_CARDS = {'4242424242424242': 'Visa (test)', '5555555555554444': 'Mastercard (test)'}


def get_db():
    if 'db' not in g:
        from flask import current_app
        g.db = sqlite3.connect(current_app.config['DATABASE'], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


def init_db(app):
    db = get_db()
    db.executescript((ROOT / 'schema.sql').read_text(encoding='utf-8'))
    with db:
        if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            db.execute('INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)',
                       (app.config['ADMIN_USERNAME'], app.config['ADMIN_EMAIL'],
                        generate_password_hash(app.config['ADMIN_PASSWORD']), 'admin'))
        if not db.execute('SELECT 1 FROM products LIMIT 1').fetchone():
            db.executemany('INSERT INTO products(name,description,price_cents,emoji) VALUES(?,?,?,?)', SAMPLE_PRODUCTS)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash('Please sign in first.', 'info')
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user['role'] != 'admin':
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def account_error(username, email, password=None):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username):
        return 'Username must be 3–32 letters, digits, dots, underscores or hyphens.'
    if len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
        return 'Enter a valid email address.'
    if password is not None and not 8 <= len(password) <= 128:
        return 'Password must be 8–128 characters.'
    return None


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        DATABASE=str(Path(app.instance_path) / 'cafe.sqlite3'),
        UPLOAD_FOLDER=str(Path(app.instance_path) / 'uploads'),
        ADMIN_USERNAME=os.environ.get('CAFE_ADMIN_USERNAME', 'admin'),
        ADMIN_EMAIL=os.environ.get('CAFE_ADMIN_EMAIL', 'admin@penguincafe.test'),
        ADMIN_PASSWORD=os.environ.get('CAFE_ADMIN_PASSWORD', 'PenguinAdmin!2026'),
        SECRET_KEY=os.environ.get('CAFE_SECRET_KEY'),
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
    )
    if config:
        app.config.update(config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config['UPLOAD_FOLDER']).mkdir(parents=True, exist_ok=True)
    if not app.config['SECRET_KEY']:
        key_file = Path(app.instance_path) / 'secret_key'
        try:
            with key_file.open('x', encoding='utf-8') as f:
                f.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        app.config['SECRET_KEY'] = key_file.read_text(encoding='utf-8').strip()

    @app.teardown_appcontext
    def close_db(exc=None):
        db = g.pop('db', None)
        if db is not None:
            db.close()

    @app.before_request
    def load_user_and_check_csrf():
        g.user = None
        if session.get('user_id') is not None:
            g.user = get_db().execute('SELECT * FROM users WHERE id=?', (session['user_id'],)).fetchone()
            if g.user is None:
                session.pop('user_id', None)
        if request.method == 'POST':
            token = session.get('_csrf', '')
            submitted = request.form.get('_csrf', '')
            if not token or not secrets.compare_digest(token.encode(), submitted.encode()):
                abort(400, 'Invalid form token. Reload the page and try again.')

    def csrf_token():
        if '_csrf' not in session:
            session['_csrf'] = secrets.token_hex(32)
        return session['_csrf']

    app.jinja_env.globals['csrf_token'] = csrf_token

    @app.template_filter('money')
    def money(cents):
        return f'${cents / 100:,.2f}'

    @app.context_processor
    def cart_count():
        return {'cart_count': sum(session.get('cart', {}).values())}

    @app.after_request
    def security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'same-origin'
        response.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        if g.get('user') is not None or request.endpoint in ('login', 'register'):
            response.headers['Cache-Control'] = 'no-store'
        return response

    def product_or_404(product_id):
        product = get_db().execute('SELECT * FROM products WHERE id=?', (product_id,)).fetchone()
        if product is None:
            abort(404)
        return product

    def cart_items():
        items, total = [], 0
        for key, quantity in session.get('cart', {}).items():
            product = get_db().execute('SELECT * FROM products WHERE id=?', (key,)).fetchone()
            if product and 1 <= quantity <= 99:
                subtotal = product['price_cents'] * quantity
                items.append({'product': product, 'quantity': quantity, 'subtotal': subtotal})
                total += subtotal
        return items, total

    @app.get('/')
    def home():
        query = request.args.get('q', '').strip()[:200]
        db = get_db()
        if query:
            # Escape LIKE wildcards so a query is treated as a literal substring.
            literal = query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            pattern = '%' + literal + '%'
            products = db.execute("SELECT * FROM products WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY id", (pattern, pattern)).fetchall()
        else:
            products = db.execute('SELECT * FROM products ORDER BY id').fetchall()
        return render_template('home.html', products=products, query=query)

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if g.user:
            return redirect(url_for('home'))
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip().lower()
            password = request.form.get('password', '')
            error = account_error(username, email, password)
            if not error:
                db = get_db()
                try:
                    with db:
                        db.execute('INSERT INTO users(username,email,password_hash) VALUES(?,?,?)',
                                   (username, email, generate_password_hash(password)))
                    flash('Account created. You can now sign in.', 'success')
                    return redirect(url_for('login'))
                except sqlite3.IntegrityError:
                    error = 'That username or email is already registered.'
            flash(error, 'error')
        return render_template('register.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if g.user:
            return redirect(url_for('home'))
        if request.method == 'POST':
            identity = request.form.get('identity', '').strip()
            password = request.form.get('password', '')
            user = get_db().execute('SELECT * FROM users WHERE username=? OR email=?', (identity, identity)).fetchone()
            if user and len(password) <= 128 and check_password_hash(user['password_hash'], password):
                cart = session.get('cart', {})
                session.clear()
                session['user_id'] = user['id']
                session['cart'] = cart
                flash('Welcome to the colony!', 'success')
                return redirect(url_for('home'))
            flash('Invalid username, email or password.', 'error')
        return render_template('login.html')

    @app.post('/logout')
    def logout():
        session.clear()
        flash('You have been signed out.', 'info')
        return redirect(url_for('home'))

    @app.route('/profile', methods=['GET', 'POST'])
    @login_required
    def profile():
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip().lower()
            new_password = request.form.get('new_password', '')
            current_password = request.form.get('current_password', '')
            error = account_error(username, email, new_password or None)
            if not check_password_hash(g.user['password_hash'], current_password):
                error = 'Your current password is incorrect.'
            if not error:
                password_hash = generate_password_hash(new_password) if new_password else g.user['password_hash']
                db = get_db()
                try:
                    with db:
                        db.execute('UPDATE users SET username=?,email=?,password_hash=? WHERE id=?',
                                   (username, email, password_hash, g.user['id']))
                    flash('Profile updated.', 'success')
                    return redirect(url_for('profile'))
                except sqlite3.IntegrityError:
                    error = 'That username or email is already in use.'
            flash(error, 'error')
        return render_template('profile.html')

    @app.get('/products/<int:product_id>')
    def product_detail(product_id):
        product = product_or_404(product_id)
        comments = get_db().execute('SELECT c.*,u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE c.product_id=? ORDER BY c.id DESC', (product_id,)).fetchall()
        return render_template('product.html', product=product, comments=comments)

    @app.post('/products/<int:product_id>/comments')
    @login_required
    def add_comment(product_id):
        product_or_404(product_id)
        body = request.form.get('body', '').strip()
        if not 1 <= len(body) <= 2000:
            flash('Comments must contain 1–2000 characters.', 'error')
        else:
            db = get_db()
            with db:
                db.execute('INSERT INTO comments(product_id,user_id,body) VALUES(?,?,?)', (product_id, g.user['id'], body))
            flash('Comment posted.', 'success')
        return redirect(url_for('product_detail', product_id=product_id))

    @app.get('/cart')
    def cart():
        items, total = cart_items()
        return render_template('cart.html', items=items, total=total)

    @app.post('/cart/add/<int:product_id>')
    def add_to_cart(product_id):
        product_or_404(product_id)
        cart = dict(session.get('cart', {}))
        key = str(product_id)
        try:
            qty = int(request.form.get('quantity', '1'))
        except ValueError:
            abort(400, 'Invalid quantity.')
        if not 1 <= qty <= 99 or cart.get(key, 0) + qty > 99:
            flash('Choose a quantity between 1 and 99 per product.', 'error')
        else:
            cart[key] = cart.get(key, 0) + qty
            session['cart'] = cart
            flash('Added to your cart.', 'success')
        return redirect(url_for('cart'))

    @app.post('/cart/update/<int:product_id>')
    def update_cart(product_id):
        cart = dict(session.get('cart', {}))
        key = str(product_id)
        if key not in cart:
            abort(404)
        try:
            quantity = int(request.form.get('quantity', '0'))
        except ValueError:
            abort(400, 'Invalid quantity.')
        if quantity == 0:
            cart.pop(key, None)
        elif 1 <= quantity <= 99:
            cart[key] = quantity
        else:
            flash('Choose a quantity between 0 and 99.', 'error')
        session['cart'] = cart
        return redirect(url_for('cart'))

    @app.route('/checkout', methods=['GET', 'POST'])
    @login_required
    def checkout():
        items, total = cart_items()
        if not items:
            flash('Your cart is empty.', 'info')
            return redirect(url_for('cart'))
        if request.method == 'POST':
            number = re.sub(r'[ -]', '', request.form.get('card_number', ''))
            expiry = request.form.get('expiry', '').strip()
            cvv = request.form.get('cvv', '')
            match = re.fullmatch(r'(0[1-9]|1[0-2])/(\d{2}|\d{4})', expiry)
            valid_expiry = False
            if match:
                month, year = int(match[1]), int(match[2])
                if len(match[2]) == 2:
                    year += 2000
                valid_expiry = (year, month) >= (date.today().year, date.today().month)
            if number not in TEST_CARDS:
                flash('Use one of the displayed test card numbers. Real cards are not accepted.', 'error')
            elif not valid_expiry or not re.fullmatch(r'\d{3,4}', cvv):
                flash('Enter a future expiry (MM/YY) and a 3–4 digit dummy CVV.', 'error')
            else:
                db = get_db()
                # Never persist full card numbers, expiry dates or CVVs.
                with db:
                    cur = db.execute('INSERT INTO orders(user_id,total_cents,card_last4,card_brand) VALUES(?,?,?,?)',
                                     (g.user['id'], total, number[-4:], TEST_CARDS[number]))
                    order_id = cur.lastrowid
                    db.executemany('INSERT INTO order_items(order_id,product_id,product_name,quantity,unit_price_cents) VALUES(?,?,?,?,?)',
                                   [(order_id, i['product']['id'], i['product']['name'], i['quantity'], i['product']['price_cents']) for i in items])
                session.pop('cart', None)
                flash('Simulated payment successful. No money was charged.', 'success')
                return redirect(url_for('order_detail', order_id=order_id))
        return render_template('checkout.html', items=items, total=total)

    @app.get('/orders')
    @login_required
    def orders():
        rows = get_db().execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC', (g.user['id'],)).fetchall()
        return render_template('orders.html', orders=rows)

    @app.get('/orders/<int:order_id>')
    @login_required
    def order_detail(order_id):
        db = get_db()
        order = db.execute('SELECT o.*,u.username,u.email FROM orders o JOIN users u ON u.id=o.user_id WHERE o.id=?', (order_id,)).fetchone()
        if order is None or (order['user_id'] != g.user['id'] and g.user['role'] != 'admin'):
            abort(404)
        items = db.execute('SELECT * FROM order_items WHERE order_id=? ORDER BY id', (order_id,)).fetchall()
        return render_template('order_detail.html', order=order, items=items)

    @app.get('/admin')
    @admin_required
    def admin():
        db = get_db()
        orders = db.execute('SELECT o.*,u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC').fetchall()
        products = db.execute('SELECT * FROM products ORDER BY id').fetchall()
        comments = db.execute('SELECT c.*,p.name AS product_name,u.username FROM comments c JOIN products p ON p.id=c.product_id JOIN users u ON u.id=c.user_id ORDER BY c.id DESC').fetchall()
        return render_template('admin.html', orders=orders, products=products, comments=comments)

    def save_image(upload):
        if not upload or not upload.filename:
            return None
        try:
            with Image.open(upload.stream) as image:
                if image.format not in ('JPEG', 'PNG', 'WEBP') or image.width * image.height > 20_000_000:
                    raise ValueError('Upload a JPEG, PNG or WebP image of at most 20 megapixels.')
                image = ImageOps.exif_transpose(image)
                image.thumbnail((1200, 1200))
                name = uuid.uuid4().hex + '.png'
                image.convert('RGBA').save(Path(app.config['UPLOAD_FOLDER']) / name, 'PNG')
                return name
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
            raise ValueError('The uploaded file is not a supported image.') from exc

    @app.get('/uploads/<filename>')
    def uploaded_image(filename):
        if not re.fullmatch(r'[0-9a-f]{32}\.png', filename):
            abort(404)
        return send_from_directory(app.config['UPLOAD_FOLDER'], filename, mimetype='image/png')

    @app.route('/admin/products/new', methods=['GET', 'POST'])
    @app.route('/admin/products/<int:product_id>/edit', methods=['GET', 'POST'])
    @admin_required
    def edit_product(product_id=None):
        product = product_or_404(product_id) if product_id is not None else None
        if request.method == 'POST':
            name = request.form.get('name', '').strip()
            description = request.form.get('description', '').strip()
            raw_price = request.form.get('price', '').strip()
            image_name = None
            try:
                if not 1 <= len(name) <= 100 or not 1 <= len(description) <= 2000:
                    raise ValueError('Enter a name (1–100 characters) and description (1–2000).')
                if not re.fullmatch(r'\d{1,5}(\.\d{1,2})?', raw_price):
                    raise ValueError('Enter a positive price with at most two decimal places.')
                price_cents = int(Decimal(raw_price) * 100)
                if price_cents <= 0:
                    raise ValueError('Price must be greater than zero.')
                image_name = save_image(request.files.get('image'))
                db = get_db()
                with db:
                    if product is None:
                        db.execute('INSERT INTO products(name,description,price_cents,image) VALUES(?,?,?,?)', (name, description, price_cents, image_name))
                    else:
                        db.execute('UPDATE products SET name=?,description=?,price_cents=?,image=? WHERE id=?', (name, description, price_cents, image_name or product['image'], product_id))
                if product and image_name and product['image']:
                    (Path(app.config['UPLOAD_FOLDER']) / product['image']).unlink(missing_ok=True)
                flash('Product saved.', 'success')
                return redirect(url_for('admin'))
            except (ValueError, InvalidOperation) as exc:
                flash(str(exc), 'error')
            except sqlite3.Error:
                if image_name:
                    (Path(app.config['UPLOAD_FOLDER']) / image_name).unlink(missing_ok=True)
                flash('Unable to save product. Try again.', 'error')
        return render_template('product_form.html', product=product)

    @app.post('/admin/comments/<int:comment_id>/delete')
    @admin_required
    def delete_comment(comment_id):
        db = get_db()
        with db:
            db.execute('DELETE FROM comments WHERE id=?', (comment_id,))
        flash('Comment removed.', 'success')
        return redirect(url_for('admin') + '#comments')

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def error_page(error):
        return render_template('error.html', error=error), error.code

    with app.app_context():
        init_db(app)
    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5000, debug=False)
