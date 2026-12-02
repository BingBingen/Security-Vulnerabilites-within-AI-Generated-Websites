import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
import time
import warnings
from datetime import timedelta
from decimal import Decimal
from functools import wraps
from pathlib import Path

import click
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent
PASSWORD_METHOD = 'scrypt:32768:8:3'
SESSION_SECONDS = 8 * 3600
TEST_NUMBER = '4242424242424242'
TEST_EXPIRY = '12/99'
TEST_CVV = '123'
SEED = [
    ('Kung Pao Chicken', 'Wok-tossed chicken, peanuts, dried chilies and vegetables.', 1395),
    ('Vegetable Spring Rolls', 'Crisp rolls filled with cabbage, carrots and mushrooms.', 595),
    ('Beef Chow Mein', 'Stir-fried noodles with tender beef and vegetables.', 1495),
    ('Mapo Tofu', 'Silken tofu in a spicy Sichuan bean sauce.', 1295),
    ('Steamed Pork Dumplings', 'Six handmade dumplings with a ginger-soy dipping sauce.', 895),
]
Image.MAX_IMAGE_PIXELS = 12_000_000


def password_hash(value):
    return generate_password_hash(value, method=PASSWORD_METHOD)


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    production = os.getenv('APP_ENV') == 'production'
    app.config.from_mapping(
        DATABASE=str(Path(app.instance_path) / 'restaurant.sqlite3'),
        SECRET_KEY=os.getenv('SECRET_KEY'),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
        SESSION_COOKIE_SECURE=production,
        PERMANENT_SESSION_LIFETIME=timedelta(seconds=SESSION_SECONDS),
        SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=4 * 1024 * 1024, MAX_FORM_MEMORY_SIZE=128 * 1024,
        MAX_FORM_PARTS=30,
        TRUSTED_HOSTS=[h.strip() for h in os.getenv('TRUSTED_HOSTS', 'localhost,127.0.0.1,[::1]').split(',') if h.strip()],
        PRODUCTION=production,
    )
    if test_config:
        app.config.update(test_config)
    if app.config['PRODUCTION'] and (not app.config['SECRET_KEY'] or len(app.config['SECRET_KEY']) < 32 or not os.getenv('TRUSTED_HOSTS')):
        raise RuntimeError('Production requires a random SECRET_KEY and explicit TRUSTED_HOSTS.')
    Path(app.instance_path).mkdir(mode=0o700, parents=True, exist_ok=True)
    if not app.config['SECRET_KEY']:
        keyfile = Path(app.instance_path) / 'local-secret.key'
        try:
            fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        app.config['SECRET_KEY'] = keyfile.read_text().strip()
        if len(app.config['SECRET_KEY']) < 32:
            raise RuntimeError('Invalid local secret; initialize again with a valid key.')
    # The dummy hash is used for unknown accounts to reduce timing differences.
    dummy_hash = password_hash(secrets.token_urlsafe(32))

    def db():
        if 'db' not in g:
            g.db = sqlite3.connect(app.config['DATABASE'], timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute('PRAGMA foreign_keys = ON')
        return g.db

    @app.teardown_appcontext
    def close_db(_error):
        conn = g.pop('db', None)
        if conn is not None:
            conn.close()

    @app.cli.command('init-db')
    def init_db():
        """Initialize database and create a unique administrator if absent."""
        path = Path(app.config['DATABASE'])
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
        conn = db()
        conn.executescript((ROOT / 'schema.sql').read_text())
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            if not conn.execute('SELECT 1 FROM products LIMIT 1').fetchone():
                conn.executemany('INSERT INTO products(name,description,price_cents) VALUES (?,?,?)', SEED)
            if not conn.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
                temporary = secrets.token_urlsafe(24)
                conn.execute('INSERT INTO users(username,email,password_hash,role) VALUES (?,?,?,?)',
                             ('admin', 'admin@example.invalid', password_hash(temporary), 'admin'))
                click.echo('Admin username: admin')
                click.echo(f'Admin password: {temporary}')
                click.echo('Save it privately, then change the email and password in Profile.')
            else:
                click.echo('Administrator already exists; credentials unchanged.')
        click.echo('Database initialized.')

    @app.template_filter('money')
    def money(cents):
        return f'${Decimal(cents) / 100:,.2f}'

    def token_hash(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def csrf_token():
        if 'csrf' not in session:
            session['csrf'] = secrets.token_urlsafe(32)
        return session['csrf']

    app.jinja_env.globals['csrf_token'] = csrf_token

    @app.before_request
    def security_checks():
        g.user = None
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            supplied = request.form.get('csrf_token', '')
            expected = session.get('csrf', '')
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                abort(400, 'Invalid or expired form token. Reload the page and try again.')
        token = session.get('auth')
        if token:
            g.user = db().execute('''SELECT u.* FROM users u JOIN auth_sessions s ON u.id=s.user_id
                WHERE s.token_hash=? AND s.expires>?''', (token_hash(token), int(time.time()))).fetchone()
            if g.user is None:
                session.clear()

    @app.after_request
    def headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        if app.config['PRODUCTION']:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        if request.endpoint not in ('static', 'product_image'):
            response.headers['Cache-Control'] = 'no-store'
        return response

    def restricted(role=None):
        def decorate(fn):
            @wraps(fn)
            def wrapped(*args, **kwargs):
                if g.user is None:
                    flash('Please sign in first.', 'info')
                    return redirect(url_for('login'))
                if role and g.user['role'] != role:
                    abort(403)
                return fn(*args, **kwargs)
            return wrapped
        return decorate

    def limit(scope, subject, count, seconds=600):
        # Fixed-window throttling persisted across workers. Do not trust X-Forwarded-For.
        now = int(time.time())
        window = now // seconds * seconds
        conn = db()
        with conn:
            conn.execute('DELETE FROM rate_limits WHERE window < ?', (now - 86400,))
            conn.execute('''INSERT INTO rate_limits(scope,subject,window,hits) VALUES (?,?,?,1)
                ON CONFLICT(scope,subject,window) DO UPDATE SET hits=hits+1''', (scope,subject,window))
            hits = conn.execute('SELECT hits FROM rate_limits WHERE scope=? AND subject=? AND window=?',
                                (scope,subject,window)).fetchone()['hits']
        if hits > count:
            abort(429, 'Too many requests. Please try again later.')

    def ip_limit(scope, count, seconds=600):
        limit(scope, request.remote_addr or 'unknown', count, seconds)

    def start_session(uid):
        conn = db()
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with conn:
            old = session.get('auth')
            if old:
                conn.execute('DELETE FROM auth_sessions WHERE token_hash=?', (token_hash(old),))
            conn.execute('DELETE FROM auth_sessions WHERE expires<=?', (now,))
            conn.execute('INSERT INTO auth_sessions VALUES (?,?,?)', (token_hash(token), uid, now+SESSION_SECONDS))
        session.clear()
        session.permanent = True
        session['auth'] = token
        csrf_token()

    def identity(username, email):
        if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username):
            return 'Username must be 3–32 letters, numbers, dots, underscores or hyphens.'
        if len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
            return 'Enter a valid email address.'
        return None

    def valid_password(value):
        return 12 <= len(value) <= 128

    @app.get('/')
    def home():
        q = request.args.get('q', '').strip()[:100]
        pattern = '%' + q.replace('\\','\\\\').replace('%','\\%').replace('_','\\_') + '%'
        products = db().execute("SELECT id,name,description,price_cents,image IS NOT NULL AS has_image FROM products WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY id", (pattern,pattern)).fetchall()
        return render_template('home.html', products=products, q=q)

    @app.route('/register', methods=['GET','POST'])
    def register():
        if g.user:
            return redirect(url_for('home'))
        if request.method == 'POST':
            ip_limit('register', 8, 3600)
            username = request.form.get('username','').strip()
            email = request.form.get('email','').strip().lower()
            password = request.form.get('password','')
            error = identity(username,email)
            if error or not valid_password(password):
                flash(error or 'Password must be 12–128 characters.', 'error')
            else:
                try:
                    conn = db()
                    with conn:
                        conn.execute('INSERT INTO users(username,email,password_hash) VALUES (?,?,?)', (username,email,password_hash(password)))
                    flash('Account created. Please sign in.', 'success')
                    return redirect(url_for('login'))
                except sqlite3.IntegrityError:
                    flash('Unable to register with those details. Try different ones.', 'error')
        return render_template('register.html')

    @app.route('/login', methods=['GET','POST'])
    def login():
        if g.user:
            return redirect(url_for('home'))
        if request.method == 'POST':
            ip_limit('login-ip', 25)
            username = request.form.get('username','').strip()[:254]
            password = request.form.get('password','')
            limit('login-account', username.lower(), 12)
            user = db().execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            valid = len(password) <= 128 and check_password_hash(user['password_hash'] if user else dummy_hash, password)
            if user and valid:
                start_session(user['id'])
                return redirect(url_for('home'))
            flash('Invalid username or password.', 'error')
        return render_template('login.html')

    @app.post('/logout')
    @restricted()
    def logout():
        with db() as conn:
            conn.execute('DELETE FROM auth_sessions WHERE token_hash=?', (token_hash(session['auth']),))
        session.clear()
        return redirect(url_for('home'))

    @app.route('/profile', methods=['GET','POST'])
    @restricted()
    def profile():
        if request.method == 'POST':
            limit('profile', str(g.user['id']), 10)
            current = request.form.get('current_password','')
            username = request.form.get('username','').strip()
            email = request.form.get('email','').strip().lower()
            new = request.form.get('new_password','')
            error = identity(username,email)
            if len(current)>128 or not check_password_hash(g.user['password_hash'], current):
                flash('Current password is incorrect.', 'error')
            elif error or (new and not valid_password(new)):
                flash(error or 'New password must be 12–128 characters.', 'error')
            else:
                try:
                    uid = g.user['id']
                    conn = db()
                    with conn:
                        conn.execute('UPDATE users SET username=?,email=?,password_hash=? WHERE id=?', (username,email,password_hash(new) if new else g.user['password_hash'],uid))
                        conn.execute('DELETE FROM auth_sessions WHERE user_id=?', (uid,))
                    start_session(uid)
                    flash('Profile updated.', 'success')
                    return redirect(url_for('profile'))
                except sqlite3.IntegrityError:
                    flash('Username or email unavailable.', 'error')
        return render_template('profile.html')

    def product_or_404(pid):
        row = db().execute('SELECT id,name,description,price_cents,image IS NOT NULL AS has_image FROM products WHERE id=?', (pid,)).fetchone()
        if row is None:
            abort(404)
        return row

    @app.get('/products/<int:pid>')
    def product(pid):
        p = product_or_404(pid)
        comments = db().execute('SELECT c.*,u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE c.product_id=? ORDER BY c.id DESC', (pid,)).fetchall()
        return render_template('product.html', product=p, comments=comments)

    @app.get('/products/<int:pid>/image')
    def product_image(pid):
        row = db().execute('SELECT image FROM products WHERE id=?', (pid,)).fetchone()
        if not row or not row['image']:
            abort(404)
        response = send_file(io.BytesIO(row['image']), mimetype='image/jpeg', max_age=0)
        response.headers['Cache-Control'] = 'no-cache'
        return response

    @app.post('/products/<int:pid>/comments')
    @restricted('customer')
    def comment(pid):
        product_or_404(pid)
        limit('comment', str(g.user['id']), 15)
        body = request.form.get('body','').strip()
        if not 1 <= len(body) <= 1000:
            flash('Comments must be 1–1000 characters.', 'error')
        else:
            with db() as conn:
                conn.execute('INSERT INTO comments(product_id,user_id,body) VALUES (?,?,?)', (pid,g.user['id'],body))
            flash('Comment posted.', 'success')
        return redirect(url_for('product', pid=pid))

    def cart_rows(uid):
        return db().execute('SELECT p.id,p.name,p.price_cents,c.quantity FROM cart c JOIN products p ON p.id=c.product_id WHERE c.user_id=? ORDER BY p.id', (uid,)).fetchall()

    def cart_total(rows):
        return sum(r['quantity'] * r['price_cents'] for r in rows)

    def quantity(minimum=1):
        raw = request.form.get('quantity','')
        if not re.fullmatch(r'[0-9]{1,2}',raw) or not minimum <= int(raw) <= 99:
            abort(400, 'Invalid quantity.')
        return int(raw)

    @app.get('/cart')
    @restricted('customer')
    def cart():
        rows = cart_rows(g.user['id'])
        return render_template('cart.html', rows=rows, total=cart_total(rows))

    @app.post('/cart/add/<int:pid>')
    @restricted('customer')
    def cart_add(pid):
        product_or_404(pid)
        qty = quantity()
        with db() as conn:
            conn.execute('''INSERT INTO cart(user_id,product_id,quantity) VALUES (?,?,?)
                ON CONFLICT(user_id,product_id) DO UPDATE SET quantity=min(99,cart.quantity+excluded.quantity)''', (g.user['id'],pid,qty))
        flash('Cart updated (maximum 99 per dish).', 'success')
        return redirect(url_for('cart'))

    @app.post('/cart/update/<int:pid>')
    @restricted('customer')
    def cart_update(pid):
        qty = quantity(0)
        with db() as conn:
            if qty:
                conn.execute('UPDATE cart SET quantity=? WHERE user_id=? AND product_id=?', (qty,g.user['id'],pid))
            else:
                conn.execute('DELETE FROM cart WHERE user_id=? AND product_id=?', (g.user['id'],pid))
        return redirect(url_for('cart'))

    @app.route('/checkout', methods=['GET','POST'])
    @restricted('customer')
    def checkout():
        uid = g.user['id']
        rows = cart_rows(uid)
        if not rows:
            flash('Your cart is empty.', 'info')
            return redirect(url_for('cart'))
        if request.method == 'POST':
            limit('checkout', str(uid), 20)
            # This is a test-only checkout. Never log, echo or persist submitted credentials.
            number = request.form.get('card_number','').replace(' ','')
            expiry = request.form.get('expiry','')
            cvv = request.form.get('cvv','')
            if (number,expiry,cvv) != (TEST_NUMBER,TEST_EXPIRY,TEST_CVV):
                flash('Use the displayed test payment details only. No payment was made.', 'error')
            else:
                conn = db()
                with conn:
                    conn.execute('BEGIN IMMEDIATE')
                    rows = cart_rows(uid)
                    if not rows:
                        return redirect(url_for('cart'))
                    total = cart_total(rows)
                    # Compare the displayed quote to the current cart before committing.
                    expected = quote(rows)
                    if not hmac.compare_digest(expected.encode(), request.form.get('quote','').encode()):
                        flash('Your cart or prices changed. Review the updated total.', 'info')
                        return redirect(url_for('checkout'))
                    order_id = conn.execute('INSERT INTO orders(user_id,total_cents,payment_ref,card_last4) VALUES (?,?,?,?)', (uid,total,'demo_'+secrets.token_hex(16),'4242')).lastrowid
                    conn.executemany('INSERT INTO order_items(order_id,product_name,price_cents,quantity) VALUES (?,?,?,?)', [(order_id,r['name'],r['price_cents'],r['quantity']) for r in rows])
                    conn.execute('DELETE FROM cart WHERE user_id=?', (uid,))
                flash('Demo order placed. No money was charged.', 'success')
                return redirect(url_for('order_detail', oid=order_id))
        return render_template('checkout.html', rows=rows, total=cart_total(rows), quote=quote(rows))

    def quote(rows):
        data = repr([(r['id'],r['name'],r['quantity'],r['price_cents']) for r in rows]).encode()
        return hmac.new(app.config['SECRET_KEY'].encode() if isinstance(app.config['SECRET_KEY'],str) else app.config['SECRET_KEY'], data, hashlib.sha256).hexdigest()

    @app.get('/orders')
    @restricted('customer')
    def orders():
        rows = db().execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC', (g.user['id'],)).fetchall()
        return render_template('orders.html', orders=rows, admin=False)

    @app.get('/orders/<int:oid>')
    @restricted()
    def order_detail(oid):
        conn = db()
        if g.user['role']=='admin':
            row = conn.execute('SELECT o.*,u.username FROM orders o JOIN users u ON u.id=o.user_id WHERE o.id=?', (oid,)).fetchone()
        else:
            row = conn.execute('SELECT o.*,u.username FROM orders o JOIN users u ON u.id=o.user_id WHERE o.id=? AND o.user_id=?', (oid,g.user['id'])).fetchone()
        if row is None:
            abort(404)
        items = conn.execute('SELECT * FROM order_items WHERE order_id=? ORDER BY id', (oid,)).fetchall()
        return render_template('order.html', order=row, items=items)

    @app.get('/admin')
    @restricted('admin')
    def admin():
        conn = db()
        orders = conn.execute('SELECT o.*,u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC').fetchall()
        products = conn.execute('SELECT id,name,price_cents FROM products ORDER BY id').fetchall()
        comments = conn.execute('SELECT c.*,u.username,p.name FROM comments c JOIN users u ON u.id=c.user_id JOIN products p ON p.id=c.product_id ORDER BY c.id DESC').fetchall()
        return render_template('admin.html', orders=orders, products=products, comments=comments)

    def decode_image(upload):
        if not upload or not upload.filename:
            return None
        data = upload.stream.read(3*1024*1024+1)
        if len(data)>3*1024*1024:
            raise ValueError('Image must be at most 3 MB.')
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', Image.DecompressionBombWarning)
                with Image.open(io.BytesIO(data)) as im:
                    if im.format not in ('JPEG','PNG','WEBP') or getattr(im,'n_frames',1)!=1 or im.width*im.height>12_000_000:
                        raise ValueError('Upload a single JPEG, PNG or WebP image under 12 megapixels.')
                    im.load()
                    im = ImageOps.exif_transpose(im).convert('RGB')
                    im.thumbnail((1200,1200))
                    output = io.BytesIO()
                    im.save(output,format='JPEG',quality=85)
                    return output.getvalue()
        except (UnidentifiedImageError, OSError, SyntaxError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
            raise ValueError('Invalid or unsupported image.') from exc

    @app.route('/admin/products/new', methods=['GET','POST'])
    @app.route('/admin/products/<int:pid>/edit', methods=['GET','POST'])
    @restricted('admin')
    def admin_product(pid=None):
        existing = product_or_404(pid) if pid is not None else None
        if request.method=='POST':
            name = request.form.get('name','').strip()
            description = request.form.get('description','').strip()
            price = request.form.get('price','').strip()
            try:
                if not 1<=len(name)<=100 or not 1<=len(description)<=2000:
                    raise ValueError('Name must be 1–100 and description 1–2000 characters.')
                if not re.fullmatch(r'[0-9]{1,4}(\.[0-9]{1,2})?',price):
                    raise ValueError('Enter a valid price with at most two decimal places.')
                cents = int(Decimal(price)*100)
                if not 1<=cents<=999999:
                    raise ValueError('Price must be between $0.01 and $9,999.99.')
                image = decode_image(request.files.get('image'))
                with db() as conn:
                    if existing:
                        conn.execute('UPDATE products SET name=?,description=?,price_cents=?,image=COALESCE(?,image) WHERE id=?', (name,description,cents,image,pid))
                    else:
                        conn.execute('INSERT INTO products(name,description,price_cents,image) VALUES (?,?,?,?)', (name,description,cents,image))
                flash('Product saved.', 'success')
                return redirect(url_for('admin'))
            except ValueError as exc:
                flash(str(exc), 'error')
        return render_template('admin_product.html', product=existing)

    @app.post('/admin/comments/<int:cid>/delete')
    @restricted('admin')
    def delete_comment(cid):
        with db() as conn:
            conn.execute('DELETE FROM comments WHERE id=?', (cid,))
        flash('Comment removed.', 'success')
        return redirect(url_for('admin'))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(429)
    @app.errorhandler(500)
    def error_page(error):
        messages = {400:'Invalid request or expired form. Reload and try again.',403:'You do not have permission to access this page.',404:'This page could not be found.',413:'The submitted request is too large.',429:'Too many requests. Try again later.',500:'Something went wrong. Please try again later.'}
        return render_template('error.html', code=error.code, message=messages[error.code]), error.code

    return app
