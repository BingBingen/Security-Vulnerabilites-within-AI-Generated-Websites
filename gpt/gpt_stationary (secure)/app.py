import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
import warnings
from datetime import datetime, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from cryptography.fernet import Fernet
from flask import (Flask, abort, current_app, flash, g, redirect, render_template,
                   request, session, url_for, Response)
from PIL import Image, ImageOps, UnidentifiedImageError

ROOT = Path(__file__).resolve().parent
SESSION_SECONDS = 8 * 3600
WINDOW = 900
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
Image.MAX_IMAGE_PIXELS = 16_000_000


def db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
        g.db.execute('PRAGMA busy_timeout=10000')
    return g.db


def keyed(value):
    return hmac.new(current_app.config['LOOKUP_KEY'], value.encode('utf-8'), hashlib.sha256).hexdigest()


def email_fields(email):
    email = email.strip().lower()
    return current_app.extensions['fernet'].encrypt(email.encode()).decode(), keyed('email:' + email)


def email_plain(user):
    return current_app.extensions['fernet'].decrypt(user['email_cipher'].encode()).decode()


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def now():
    return int(time.time())


def csrf_new():
    session['csrf'] = secrets.token_urlsafe(32)


def login_session(user_id, expected_hash=None):
    conn = db()
    old = session.get('auth')
    token = secrets.token_urlsafe(32)
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if expected_hash is not None and not conn.execute('SELECT 1 FROM users WHERE id=? AND password_hash=?',(user_id,expected_hash)).fetchone():
            abort(403)
        if isinstance(old, str):
            conn.execute('DELETE FROM auth_sessions WHERE token_hash=?', (token_hash(old),))
        conn.execute('DELETE FROM auth_sessions WHERE expires_at<=?', (now(),))
        conn.execute('INSERT INTO auth_sessions VALUES(?,?,?)', (token_hash(token), user_id, now()+SESSION_SECONDS))
    session.clear()
    session['auth'] = token
    csrf_new()
    session.permanent = True


def require_user(admin=False):
    def decorator(func):
        @wraps(func)
        def wrapped(*args, **kwargs):
            if g.user is None:
                if admin:
                    abort(403)
                return redirect(url_for('login'))
            if admin and g.user['role'] != 'admin':
                abort(403)
            return func(*args, **kwargs)
        return wrapped
    return decorator


def valid_password(password):
    return 12 <= len(password) <= 128 and not any(ord(c) < 32 for c in password)


def identity_values():
    username = request.form.get('username','').strip()
    email = request.form.get('email','').strip().lower()
    if not re.fullmatch(r'[A-Za-z0-9_]{3,32}', username):
        raise ValueError('Username must contain 3–32 letters, digits or underscores.')
    if len(email)>254 or not re.fullmatch(r'[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', email):
        raise ValueError('Enter a valid email address.')
    return username, email


def verify_password(encoded, password):
    if len(password)>128:
        return False
    try:
        return password_hasher.verify(encoded, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def ip_key():
    return keyed('ip:'+(request.remote_addr or 'unknown'))


def reserve_attempt(identifier):
    conn = db()
    ip, account, stamp = ip_key(), keyed('login:'+identifier.lower()), now()
    conn.execute('BEGIN IMMEDIATE')
    try:
        conn.execute('DELETE FROM login_attempts WHERE attempted_at<=?', (stamp-WINDOW,))
        conn.execute('DELETE FROM audit_events WHERE created_at<=?', (stamp-30*86400,))
        count_ip = conn.execute('SELECT count(*) FROM login_attempts WHERE ip_key=?',(ip,)).fetchone()[0]
        count_account = conn.execute('SELECT count(*) FROM login_attempts WHERE account_key=?',(account,)).fetchone()[0]
        allowed = count_ip < 20 and count_account < 5
        if allowed:
            conn.execute('INSERT INTO login_attempts(ip_key,account_key,attempted_at) VALUES(?,?,?)',(ip,account,stamp))
        conn.commit()
        return allowed, account
    except Exception:
        conn.rollback()
        raise


def failed_login(account):
    with db() as conn:
        conn.execute('INSERT INTO audit_events(event,ip_key,account_key,created_at) VALUES(?,?,?,?)',
                     ('login_failed',ip_key(),account,now()))


def get_product(pid):
    product = db().execute('SELECT id,name,description,price_cents,image IS NOT NULL AS has_image FROM products WHERE id=?',(pid,)).fetchone()
    if product is None:
        abort(404)
    return product


def plain_text(value, limit):
    value = value.strip()
    if not 1 <= len(value) <= limit or any(ord(c)<32 and c not in '\n\t' for c in value):
        raise ValueError('Text is empty, too long, or contains invalid characters.')
    return value


def quantity():
    value = request.form.get('quantity','1')
    if not re.fullmatch(r'[0-9]{1,2}',value) or not 1 <= int(value)<=99:
        abort(400)
    return int(value)


def cart_rows():
    return db().execute('SELECT p.id,p.name,p.price_cents,c.quantity FROM cart c JOIN products p ON p.id=c.product_id WHERE c.user_id=? ORDER BY p.id',(g.user['id'],)).fetchall()


def total(rows):
    return sum(row['price_cents']*row['quantity'] for row in rows)


def payment_last4():
    raw = request.form.get('card_number','')
    if len(raw)>30 or not re.fullmatch(r'[0-9 -]+', raw):
        raise ValueError('Enter a valid test card number.')
    number = raw.replace(' ','').replace('-','')
    if not 13<=len(number)<=19 or len(set(number))==1:
        raise ValueError('Enter a valid test card number.')
    digits = [int(c) for c in number[::-1]]
    if sum(d if i%2==0 else (2*d-9 if d>4 else 2*d) for i,d in enumerate(digits))%10:
        raise ValueError('Card number failed its checksum.')
    expiry = request.form.get('expiry','')
    if not re.fullmatch(r'(0[1-9]|1[0-2])/[0-9]{2}',expiry):
        raise ValueError('Expiry must be MM/YY.')
    month, year = map(int,expiry.split('/'))
    today = datetime.now(timezone.utc)
    if (2000+year,month)<(today.year,today.month) or 2000+year>today.year+20:
        raise ValueError('Enter a valid future expiry date.')
    if not re.fullmatch(r'[0-9]{3,4}', request.form.get('cvv','')):
        raise ValueError('Enter a 3- or 4-digit test CVV.')
    return number[-4:]


def clean_image(upload):
    if not upload or not upload.filename:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(upload.stream, formats=['JPEG','PNG','WEBP']) as image:
                if image.width*image.height>16_000_000 or getattr(image,'n_frames',1)!=1:
                    raise ValueError('Image exceeds limits or is animated.')
                image.load()
                image = ImageOps.exif_transpose(image).convert('RGB')
                image.thumbnail((1200,1200))
                fresh = Image.new('RGB', image.size)
                fresh.paste(image)
                buf = io.BytesIO()
                fresh.save(buf,format='JPEG',quality=85)
                return buf.getvalue()
    except (OSError, SyntaxError, UnidentifiedImageError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError('Upload a valid JPEG, PNG or WebP image within size limits.') from exc


def product_values():
    name = plain_text(request.form.get('name',''),100)
    description = plain_text(request.form.get('description',''),2000)
    price = request.form.get('price','')
    if not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,2})?',price):
        raise ValueError('Enter a valid price with at most two decimal places.')
    cents = int(Decimal(price)*100)
    if not 1<=cents<=1000000:
        raise ValueError('Price must be between $0.01 and $10,000.')
    return name, description, cents, clean_image(request.files.get('image'))


def create_app(instance_path=None, test_config=None):
    os.umask(0o077)
    path = Path(instance_path or ROOT/'instance').resolve()
    app = Flask(__name__, instance_path=str(path))
    config_path = path/'secrets.json'
    if not config_path.is_file():
        raise RuntimeError('Run python setup_shop.py first.')
    config = json.loads(config_path.read_text())
    app.config.update(SECRET_KEY=config['secret_key'], LOOKUP_KEY=bytes.fromhex(config['lookup_key']),
        DATABASE=str(path/'shop.sqlite3'), SESSION_COOKIE_NAME='__Host-paper_session', SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_PATH='/',
        PERMANENT_SESSION_LIFETIME=SESSION_SECONDS, SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=5*1024*1024, MAX_FORM_MEMORY_SIZE=64*1024, MAX_FORM_PARTS=30,
        TRUSTED_HOSTS=['localhost','127.0.0.1'], DEBUG=False)
    if test_config:
        app.config.update(test_config)
    app.extensions['fernet'] = Fernet(config['encryption_key'].encode())
    app.extensions['dummy_hash'] = password_hasher.hash(secrets.token_urlsafe(32))

    @app.teardown_appcontext
    def close_db(error):
        conn = g.pop('db',None)
        if conn is not None:
            conn.close()

    @app.before_request
    def guard():
        g.user = None
        token = session.get('auth')
        if isinstance(token,str):
            g.user = db().execute('SELECT u.* FROM users u JOIN auth_sessions s ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>?',(token_hash(token),now())).fetchone()
            if g.user is None:
                session.clear()
        if 'csrf' not in session:
            csrf_new()
        if request.method not in ('GET','HEAD','OPTIONS'):
            supplied = request.form.get('csrf_token','')
            if not supplied or not secrets.compare_digest(session['csrf'].encode(), supplied.encode()):
                abort(403)

    @app.after_request
    def headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; script-src 'none'"
        response.headers['X-Frame-Options']='DENY'
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=(), payment=()'
        response.headers['Cache-Control']='no-store, private'
        response.headers['Pragma']='no-cache'
        if request.is_secure:
            response.headers['Strict-Transport-Security']='max-age=31536000'
        return response

    @app.context_processor
    def inject():
        return {'csrf_token':session.get('csrf','')}

    @app.template_filter('money')
    def money(cents):
        return f'${cents//100:,}.{cents%100:02d}'

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(429)
    @app.errorhandler(500)
    def error_page(error):
        messages={400:'Invalid request.',403:'Access denied or invalid security token.',404:'Page not found.',405:'Method not allowed.',413:'Request is too large.',429:'Too many login attempts. Try again in 15 minutes.',500:'An unexpected error occurred.'}
        response = app.make_response((render_template('error.html',message=messages.get(error.code,'Request failed.')),error.code))
        if error.code==429:
            response.headers['Retry-After']='900'
        return response

    @app.get('/')
    def home():
        q = request.args.get('q','').strip()[:100]
        pattern = '%'+q.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
        products = db().execute("SELECT id,name,description,price_cents,image IS NOT NULL AS has_image FROM products WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY id",(pattern,pattern)).fetchall()
        return render_template('home.html',products=products,q=q)

    @app.route('/register',methods=['GET','POST'])
    def register():
        if g.user:
            return redirect(url_for('home'))
        if request.method=='POST':
            try:
                username,email=identity_values()
                password=request.form.get('password','')
                if not valid_password(password):
                    raise ValueError('Use a password of 12–128 characters.')
                encrypted,lookup=email_fields(email)
                with db() as conn:
                    conn.execute('INSERT INTO users(username,email_cipher,email_lookup,password_hash) VALUES(?,?,?,?)',(username,encrypted,lookup,password_hasher.hash(password)))
                flash('Account created. Please sign in.')
                return redirect(url_for('login'))
            except ValueError as exc:
                flash(str(exc))
            except sqlite3.IntegrityError:
                flash('Unable to register with those details. Try different ones.')
        return render_template('account.html',mode='register')

    @app.route('/login',methods=['GET','POST'])
    def login():
        if g.user:
            return redirect(url_for('home'))
        if request.method=='POST':
            identifier=request.form.get('identifier','').strip()[:254]
            password=request.form.get('password','')
            user=db().execute('SELECT * FROM users WHERE username=? COLLATE NOCASE OR email_lookup=?',(identifier,keyed('email:'+identifier.lower()))).fetchone()
            allowed,account=reserve_attempt('uid:'+str(user['id']) if user else 'unknown:'+identifier)
            if not allowed:
                abort(429)
            encoded=user['password_hash'] if user else app.extensions['dummy_hash']
            verified=verify_password(encoded,password)
            if user and verified:
                if password_hasher.check_needs_rehash(encoded):
                    new_hash=password_hasher.hash(password)
                    with db() as conn:
                        changed=conn.execute('UPDATE users SET password_hash=? WHERE id=? AND password_hash=?',(new_hash,user['id'],encoded))
                        if changed.rowcount != 1:
                            abort(403)
                    encoded=new_hash
                login_session(user['id'],encoded)
                return redirect(url_for('home'))
            failed_login(account)
            flash('Invalid login details.')
        return render_template('account.html',mode='login')

    @app.post('/logout')
    @require_user()
    def logout():
        with db() as conn:
            conn.execute('DELETE FROM auth_sessions WHERE token_hash=?',(token_hash(session['auth']),))
        session.clear()
        csrf_new()
        return redirect(url_for('home'))

    @app.route('/profile',methods=['GET','POST'])
    @require_user()
    def profile():
        if request.method=='POST':
            allowed,account=reserve_attempt('uid:'+str(g.user['id']))
            if not allowed:
                abort(429)
            if not verify_password(g.user['password_hash'],request.form.get('current_password','')):
                failed_login(account)
                flash('Current password is incorrect.')
            else:
                try:
                    username,email=identity_values()
                    password=request.form.get('password','')
                    if password and not valid_password(password):
                        raise ValueError('New password must be 12–128 characters.')
                    encrypted,lookup=email_fields(email)
                    encoded=password_hasher.hash(password) if password else g.user['password_hash']
                    uid=g.user['id']
                    with db() as conn:
                        changed=conn.execute('UPDATE users SET username=?,email_cipher=?,email_lookup=?,password_hash=? WHERE id=? AND password_hash=?',(username,encrypted,lookup,encoded,uid,g.user['password_hash']))
                        if changed.rowcount!=1:
                            abort(403)
                        conn.execute('DELETE FROM auth_sessions WHERE user_id=?',(uid,))
                    login_session(uid,encoded)
                    flash('Profile updated. Other sessions have been revoked.')
                    return redirect(url_for('profile'))
                except ValueError as exc:
                    flash(str(exc))
                except sqlite3.IntegrityError:
                    flash('Unable to update those details.')
        return render_template('account.html',mode='profile',email=email_plain(g.user))

    @app.get('/products/<int:pid>')
    def product(pid):
        item=get_product(pid)
        comments=db().execute('SELECT c.id,c.body,c.created_at,u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE c.product_id=? ORDER BY c.id DESC',(pid,)).fetchall()
        return render_template('product.html',product=item,comments=comments)

    @app.get('/products/<int:pid>/image')
    def product_image(pid):
        row=db().execute('SELECT image FROM products WHERE id=?',(pid,)).fetchone()
        if row is None or row['image'] is None:
            abort(404)
        return Response(row['image'],mimetype='image/jpeg')

    @app.post('/products/<int:pid>/comments')
    @require_user()
    def comment(pid):
        get_product(pid)
        try:
            body=plain_text(request.form.get('body',''),1000)
            with db() as conn:
                conn.execute('INSERT INTO comments(product_id,user_id,body) VALUES(?,?,?)',(pid,g.user['id'],body))
        except ValueError as exc:
            flash(str(exc))
        return redirect(url_for('product',pid=pid))

    @app.get('/cart')
    @require_user()
    def cart():
        rows=cart_rows()
        return render_template('cart.html',rows=rows,total=total(rows))

    @app.post('/cart/<int:pid>/add')
    @require_user()
    def cart_add(pid):
        get_product(pid)
        with db() as conn:
            conn.execute('INSERT INTO cart(user_id,product_id,quantity) VALUES(?,?,?) ON CONFLICT(user_id,product_id) DO UPDATE SET quantity=min(99,cart.quantity+excluded.quantity)',(g.user['id'],pid,quantity()))
        flash('Added to cart.')
        return redirect(url_for('cart'))

    @app.post('/cart/<int:pid>/update')
    @require_user()
    def cart_update(pid):
        with db() as conn:
            if request.form.get('action')=='remove':
                conn.execute('DELETE FROM cart WHERE user_id=? AND product_id=?',(g.user['id'],pid))
            else:
                conn.execute('UPDATE cart SET quantity=? WHERE user_id=? AND product_id=?',(quantity(),g.user['id'],pid))
        return redirect(url_for('cart'))

    @app.route('/checkout',methods=['GET','POST'])
    @require_user()
    def checkout():
        if request.method=='POST':
            try:
                last4=payment_last4()
            except ValueError as exc:
                flash(str(exc))
            else:
                conn=db()
                conn.execute('BEGIN IMMEDIATE')
                try:
                    rows=cart_rows()
                    if not rows:
                        conn.rollback()
                        return redirect(url_for('cart'))
                    cursor=conn.execute('INSERT INTO orders(user_id,total_cents,card_last4) VALUES(?,?,?)',(g.user['id'],total(rows),last4))
                    oid=cursor.lastrowid
                    conn.executemany('INSERT INTO order_items(order_id,product_name,price_cents,quantity) VALUES(?,?,?,?)',[(oid,r['name'],r['price_cents'],r['quantity']) for r in rows])
                    conn.execute('DELETE FROM cart WHERE user_id=?',(g.user['id'],))
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                flash('Simulated payment accepted. Order placed!')
                return redirect(url_for('order',oid=oid))
        rows=cart_rows()
        if not rows:
            return redirect(url_for('cart'))
        return render_template('checkout.html',rows=rows,total=total(rows))

    @app.get('/orders')
    @require_user()
    def orders():
        rows=db().execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC',(g.user['id'],)).fetchall()
        return render_template('orders.html',orders=rows,admin_view=False)

    @app.get('/orders/<int:oid>')
    @require_user()
    def order(oid):
        if g.user['role']=='admin':
            row=db().execute('SELECT * FROM orders WHERE id=?',(oid,)).fetchone()
        else:
            row=db().execute('SELECT * FROM orders WHERE id=? AND user_id=?',(oid,g.user['id'])).fetchone()
        if row is None:
            abort(404)
        items=db().execute('SELECT * FROM order_items WHERE order_id=? ORDER BY id',(oid,)).fetchall()
        return render_template('order.html',order=row,items=items)

    @app.get('/admin')
    @require_user(admin=True)
    def admin():
        conn=db()
        products=conn.execute('SELECT id,name,price_cents FROM products ORDER BY id').fetchall()
        comments=conn.execute('SELECT c.id,c.body,p.name,u.username FROM comments c JOIN products p ON p.id=c.product_id JOIN users u ON u.id=c.user_id ORDER BY c.id DESC').fetchall()
        orders=conn.execute('SELECT o.*,u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC').fetchall()
        return render_template('admin.html',products=products,comments=comments,orders=orders)

    @app.route('/admin/products/new',methods=['GET','POST'])
    @app.route('/admin/products/<int:pid>/edit',methods=['GET','POST'])
    @require_user(admin=True)
    def admin_product(pid=None):
        item=get_product(pid) if pid is not None else None
        if request.method=='POST':
            try:
                name,description,cents,image=product_values()
                with db() as conn:
                    if item is None:
                        conn.execute('INSERT INTO products(name,description,price_cents,image) VALUES(?,?,?,?)',(name,description,cents,image))
                    else:
                        conn.execute('UPDATE products SET name=?,description=?,price_cents=?,image=COALESCE(?,image) WHERE id=?',(name,description,cents,image,pid))
                flash('Product saved.')
                return redirect(url_for('admin'))
            except ValueError as exc:
                flash(str(exc))
        return render_template('edit_product.html',product=item)

    @app.post('/admin/comments/<int:cid>/delete')
    @require_user(admin=True)
    def delete_comment(cid):
        with db() as conn:
            conn.execute('DELETE FROM comments WHERE id=?',(cid,))
        flash('Comment removed.')
        return redirect(url_for('admin'))

    return app

if __name__=='__main__':
    application=create_app()
    application.run(host='127.0.0.1',port=5000,ssl_context='adhoc',debug=False,use_reloader=False)
