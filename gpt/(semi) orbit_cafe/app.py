import os, sqlite3, secrets, re, hmac, io
from pathlib import Path
from functools import wraps
from decimal import Decimal, InvalidOperation
from flask import Flask, render_template, request, redirect, url_for, session, g, abort, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from PIL import Image

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32), MAX_CONTENT_LENGTH=4*1024*1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY') == '1')
Path(app.instance_path).mkdir(exist_ok=True)
DB = Path(app.instance_path)/'cafe.sqlite3'
ADMIN_USER = 'orbit_admin'

def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

@app.teardown_appcontext
def close_db(error):
    if 'db' in g: g.db.close()

def init_db():
    d = db()
    d.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE NOT NULL, email TEXT UNIQUE COLLATE NOCASE NOT NULL, password TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL, price INTEGER NOT NULL CHECK(price>0), image BLOB);
    CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), product_id INTEGER NOT NULL REFERENCES products(id), body TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), total INTEGER NOT NULL, last4 TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS items(order_id INTEGER NOT NULL REFERENCES orders(id), name TEXT NOT NULL, price INTEGER NOT NULL, quantity INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY, count INTEGER NOT NULL, start INTEGER NOT NULL);''')
    if not d.execute('SELECT 1 FROM users WHERE admin=1').fetchone():
        password = os.environ.get('ADMIN_PASSWORD') or secrets.token_urlsafe(18)
        d.execute('INSERT INTO users(username,email,password,admin) VALUES(?,?,?,1)',(ADMIN_USER,'admin@example.invalid',generate_password_hash(password)))
        if not os.environ.get('ADMIN_PASSWORD'): print(f'Initial admin: {ADMIN_USER} / {password}', flush=True)
    if not d.execute('SELECT 1 FROM products').fetchone():
        d.executemany('INSERT INTO products(name,description,price) VALUES(?,?,?)', [('Nebula Latte','Vanilla espresso with steamed milk.',525),('Moon Dust Mocha','Dark chocolate and espresso.',575),('Saturn Rings','Cinnamon sugar pastry rings.',375),('Cosmic Cold Brew','Slow-steeped coffee served over ice.',475),('Meteor Brownie','Rich chocolate brownie with sea salt.',425)])
    d.commit()

@app.before_request
def before():
    g.user = db().execute('SELECT * FROM users WHERE id=?',(session.get('uid'),)).fetchone()
    if g.user and g.user['version'] != session.get('version'): session.clear(); g.user=None
    if request.method == 'POST':
        token = session.get('csrf','')
        if not token or not hmac.compare_digest(token, request.form.get('csrf','')): abort(400)

@app.context_processor
def context():
    if 'csrf' not in session: session['csrf']=secrets.token_hex(32)
    return dict(csrf=session['csrf'])

@app.after_request
def headers(r):
    r.headers['Content-Security-Policy']="default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    r.headers['X-Content-Type-Options']='nosniff'
    r.headers['X-Frame-Options']='DENY'
    r.headers['Referrer-Policy']='no-referrer'
    r.headers['Cache-Control']='no-store'
    if app.config['SESSION_COOKIE_SECURE']: r.headers['Strict-Transport-Security']='max-age=31536000'
    return r

@app.template_filter('money')
def money(cents): return f'${cents/100:.2f}'

def protected(admin=False):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args,**kwargs):
            if not g.user: return redirect(url_for('login'))
            if admin and not g.user['admin']: abort(403)
            return fn(*args,**kwargs)
        return wrapped
    return decorate

def field(name, limit):
    value=request.form.get(name,'').strip()
    if not value or len(value)>limit: raise ValueError(f'Invalid {name}.')
    return value

def identity():
    name=field('username',32); email=field('email',254)
    if not re.fullmatch(r'[A-Za-z0-9_]{3,32}',name) or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email): raise ValueError('Invalid username or email.')
    return name,email

def password_field():
    p=request.form.get('password','')
    if not 12<=len(p)<=128: raise ValueError('Use a password of 12–128 characters.')
    return p

def limit_auth():
    import time
    now=int(time.time()); key=request.remote_addr or 'unknown'; d=db()
    d.execute('DELETE FROM attempts WHERE start<?',(now-300,))
    d.execute('INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1',(key,now)); d.commit()
    if d.execute('SELECT count FROM attempts WHERE key=?',(key,)).fetchone()[0]>20: abort(429)

@app.route('/')
def home():
    q=request.args.get('q','')[:100]
    products=db().execute('SELECT * FROM products WHERE instr(lower(name),lower(?))>0 OR instr(lower(description),lower(?))>0 ORDER BY id',(q,q)).fetchall()
    return render_template('home.html',products=products,q=q)

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        limit_auth()
        try:
            name,email=identity(); p=password_field()
            db().execute('INSERT INTO users(username,email,password) VALUES(?,?,?)',(name,email,generate_password_hash(p))); db().commit()
            return redirect(url_for('login'))
        except (ValueError,sqlite3.IntegrityError): db().rollback(); flash('Invalid details or account already exists.')
    return render_template('account.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        limit_auth(); name=request.form.get('username','')[:254]; p=request.form.get('password','')
        user=db().execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
        if len(p)<=128 and check_password_hash(user['password'] if user else DUMMY_HASH,p) and user:
            session.clear(); session.update(uid=user['id'],version=user['version']); return redirect(url_for('home'))
        flash('Invalid credentials.')
    return render_template('account.html',mode='login')

@app.post('/logout')
def logout(): session.clear(); return redirect(url_for('home'))

@app.route('/profile',methods=['GET','POST'])
@protected()
def profile():
    if request.method=='POST':
        limit_auth()
        try:
            current=request.form.get('current','')
            if len(current)>128 or not check_password_hash(g.user['password'],current): raise ValueError('Incorrect current password.')
            name,email=identity(); p=generate_password_hash(password_field()) if request.form.get('password') else g.user['password']
            db().execute('UPDATE users SET username=?,email=?,password=?,version=version+1 WHERE id=?',(name,email,p,g.user['id'])); db().commit(); session.clear(); flash('Profile updated. Sign in again.'); return redirect(url_for('login'))
        except (ValueError,sqlite3.IntegrityError): db().rollback(); flash('Unable to update profile. Check your details.')
    return render_template('account.html',mode='profile')

def product(pid):
    p=db().execute('SELECT * FROM products WHERE id=?',(pid,)).fetchone()
    if not p: abort(404)
    return p

@app.get('/product/<int:pid>')
def detail(pid):
    return render_template('product.html',p=product(pid),comments=db().execute('SELECT comments.*,users.username FROM comments JOIN users ON users.id=comments.user_id WHERE product_id=? ORDER BY comments.id DESC',(pid,)).fetchall())

@app.post('/product/<int:pid>/comment')
@protected()
def comment(pid):
    product(pid)
    try:
        db().execute('INSERT INTO comments(user_id,product_id,body) VALUES(?,?,?)',(g.user['id'],pid,field('body',1000))); db().commit()
    except ValueError: flash('Enter a comment of 1–1000 characters.')
    return redirect(url_for('detail',pid=pid))

@app.get('/image/<int:pid>')
def image(pid):
    data=product(pid)['image']
    if not data: abort(404)
    return send_file(io.BytesIO(data),mimetype='image/png')

@app.post('/cart/<int:pid>')
@protected()
def add_cart(pid):
    product(pid); cart=session.get('cart',{}); key=str(pid)
    if request.form.get('action')=='remove': cart.pop(key,None)
    elif len(cart)<30 or key in cart: cart[key]=min(cart.get(key,0)+1,20)
    session['cart']=cart; return redirect(url_for('cart'))

def cart_data():
    rows=[]
    for pid,qty in session.get('cart',{}).items():
        p=product(int(pid)); rows.append(dict(id=p['id'],name=p['name'],price=p['price'],qty=qty))
    return rows,sum(r['price']*r['qty'] for r in rows)

@app.get('/cart')
@protected()
def cart():
    rows,total=cart_data(); return render_template('cart.html',rows=rows,total=total)

@app.route('/checkout',methods=['GET','POST'])
@protected()
def checkout():
    rows,total=cart_data()
    if not rows: return redirect(url_for('cart'))
    if request.method=='POST':
        # Sandbox only: explicitly reject real card numbers; never retain CVV or expiry.
        if request.form.get('card','').replace(' ','')!='4242424242424242' or not re.fullmatch(r'(0[1-9]|1[0-2])/\d{2}',request.form.get('expiry','')) or not re.fullmatch(r'\d{3}',request.form.get('cvv','')):
            flash('Use the demo card and a fictional expiry/CVV.')
        else:
            d=db()
            with d:
                oid=d.execute('INSERT INTO orders(user_id,total,last4) VALUES(?,?,?)',(g.user['id'],total,'4242')).lastrowid
                d.executemany('INSERT INTO items VALUES(?,?,?,?)',[(oid,r['name'],r['price'],r['qty']) for r in rows])
            session.pop('cart',None); return redirect(url_for('order',oid=oid))
    return render_template('checkout.html',total=total)

@app.get('/orders')
@protected()
def orders():
    return render_template('orders.html',orders=db().execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC',(g.user['id'],)).fetchall())

@app.get('/order/<int:oid>')
@protected()
def order(oid):
    o=db().execute('SELECT * FROM orders WHERE id=?',(oid,)).fetchone()
    if not o or (o['user_id']!=g.user['id'] and not g.user['admin']): abort(404)
    return render_template('order.html',o=o,items=db().execute('SELECT * FROM items WHERE order_id=?',(oid,)).fetchall())

@app.get('/admin')
@protected(True)
def admin():
    d=db(); return render_template('admin.html',orders=d.execute('SELECT orders.*,users.username FROM orders JOIN users ON users.id=orders.user_id ORDER BY orders.id DESC').fetchall(),products=d.execute('SELECT * FROM products').fetchall(),comments=d.execute('SELECT comments.*,users.username FROM comments JOIN users ON users.id=comments.user_id ORDER BY comments.id DESC').fetchall())

@app.route('/admin/product',defaults={'pid':None},methods=['GET','POST'])
@app.route('/admin/product/<int:pid>',methods=['GET','POST'])
@protected(True)
def edit_product(pid):
    p=product(pid) if pid else None
    if request.method=='POST':
        try:
            name=field('name',100); desc=field('description',2000); raw=field('price',10)
            if not re.fullmatch(r'\d{1,5}(\.\d{1,2})?',raw): raise ValueError()
            price=int(Decimal(raw)*100)
            if price<=0: raise ValueError()
            data=p['image'] if p else None; upload=request.files.get('image')
            if upload and upload.filename:
                with Image.open(upload.stream) as im:
                    if im.format not in ('PNG','JPEG','WEBP') or im.width*im.height>4000000: raise ValueError()
                    im.thumbnail((1000,1000)); out=io.BytesIO(); im.convert('RGB').save(out,format='PNG'); data=out.getvalue()
            if p: db().execute('UPDATE products SET name=?,description=?,price=?,image=? WHERE id=?',(name,desc,price,data,pid))
            else: db().execute('INSERT INTO products(name,description,price,image) VALUES(?,?,?,?)',(name,desc,price,data))
            db().commit(); return redirect(url_for('admin'))
        except (ValueError,OSError,InvalidOperation,Image.DecompressionBombError): flash('Invalid product details or image.')
    return render_template('edit.html',p=p)

@app.post('/admin/comment/<int:cid>/delete')
@protected(True)
def delete_comment(cid):
    db().execute('DELETE FROM comments WHERE id=?',(cid,)); db().commit(); return redirect(url_for('admin'))

DUMMY_HASH=generate_password_hash(secrets.token_hex(32))
with app.app_context(): init_db()
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
