import os, re, sqlite3, secrets, time, hmac, hashlib, logging, io, getpass
from pathlib import Path
from functools import wraps
from flask import Flask, g, request, render_template, redirect, url_for, abort, make_response, send_file, flash
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from PIL import Image, ImageOps
import click

app = Flask(__name__, instance_relative_config=True)
app.config.update(MAX_CONTENT_LENGTH=5*1024*1024, MAX_FORM_MEMORY_SIZE=128*1024, MAX_FORM_PARTS=30, DEBUG=False)
Path(app.instance_path).mkdir(mode=0o700, parents=True, exist_ok=True)
DB = Path(app.instance_path)/'cafe.sqlite3'
PH = PasswordHasher()
DUMMY = PH.hash(secrets.token_urlsafe(32))
TTL = 1800
Image.MAX_IMAGE_PIXELS = 12_000_000
logging.basicConfig(level=logging.INFO)

def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

@app.teardown_appcontext
def close(exc):
    conn = g.pop('db', None)
    if conn is not None: conn.close()

def digest(s): return hashlib.sha256(s.encode()).hexdigest()

def new_session(uid=None):
    db().execute("DELETE FROM sessions WHERE expires<=?",(int(time.time()),))
    if getattr(g,'sid',None): db().execute('DELETE FROM sessions WHERE token=?',(digest(g.sid),))
    g.sid = secrets.token_urlsafe(32)
    g.csrf = secrets.token_urlsafe(32)
    db().execute('INSERT INTO sessions VALUES (?,?,?,?)',(digest(g.sid),uid,g.csrf,int(time.time())+TTL))
    db().commit()
    g.set_cookie = True

@app.before_request
def load():
    if request.endpoint == 'static': return
    g.sid = request.cookies.get('cafe_session','')
    g.set_cookie = False
    g.user = None
    row = db().execute('SELECT * FROM sessions WHERE token=? AND expires>?',(digest(g.sid),int(time.time()))).fetchone() if g.sid else None
    if row:
        g.csrf = row['csrf']
        if row['uid']: g.user = db().execute('SELECT id,username,email,admin FROM users WHERE id=?',(row['uid'],)).fetchone()
    else: new_session()
    if request.method == 'POST':
        token = request.form.get('csrf','')
        if not hmac.compare_digest(token.encode(),g.csrf.encode()): abort(403)
        # Consume token atomically; stale forms must be reloaded.
        fresh = secrets.token_urlsafe(32)
        result = db().execute('UPDATE sessions SET csrf=? WHERE token=? AND csrf=?',(fresh,digest(g.sid),g.csrf))
        db().commit()
        if result.rowcount != 1: abort(403)
        g.csrf = fresh

@app.after_request
def headers(r):
    if getattr(g,'set_cookie',False): r.set_cookie('cafe_session',g.sid,max_age=TTL,secure=True,httponly=True,samesite='Lax',path='/')
    r.headers.update({'Content-Security-Policy':"default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Strict-Transport-Security':'max-age=31536000','Permissions-Policy':'camera=(), microphone=(), geolocation=()','Cache-Control':'no-store','Cross-Origin-Resource-Policy':'same-origin'})
    return r

def auth(admin=False):
    def deco(fn):
        @wraps(fn)
        def inner(*a,**kw):
            if not g.user: return redirect(url_for('login'))
            if admin and not g.user['admin']: abort(403)
            return fn(*a,**kw)
        return inner
    return deco

def field(name,limit=200):
    s=request.form.get(name,'').strip()
    if not s or len(s)>limit or any(ord(c)<32 for c in s): abort(400)
    return s

def identity():
    u=field('username',40); e=field('email',254).lower()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}',u) or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',e): abort(400)
    return u,e

def password():
    p=request.form.get('password','')
    if not 12<=len(p)<=128: abort(400)
    return p

def verify(h,p):
    try: return PH.verify(h,p)
    except VerificationError: return False

def limited(key, maximum=5, window=900):
    c=db(); now=int(time.time()); c.execute('BEGIN IMMEDIATE')
    c.execute('DELETE FROM attempts WHERE ts<?',(now-window,))
    n=c.execute('SELECT COUNT(*) FROM attempts WHERE key=?',(key,)).fetchone()[0]
    if n<maximum: c.execute('INSERT INTO attempts VALUES (?,?)',(key,now))
    c.commit(); return n>=maximum

@app.cli.command('init-db')
def init_db():
    db().executescript(Path(__file__).with_name('schema.sql').read_text()); db().commit(); click.echo('Database initialized.')

@app.cli.command('create-admin')
@click.option('--username',prompt=True)
@click.option('--email',prompt=True)
def create_admin(username,email):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}',username) or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(email)>254: raise click.ClickException('Invalid identity')
    p=getpass.getpass('Password (12–128 characters): ')
    if not 12<=len(p)<=128 or p!=getpass.getpass('Confirm password: '): raise click.ClickException('Invalid password or mismatch')
    db().execute('INSERT INTO users(username,email,password,admin) VALUES (?,?,?,1)',(username,email.lower(),PH.hash(p))); db().commit(); click.echo('Admin created.')

@app.route('/')
def home():
    q=request.args.get('q','')[:100]; pattern='%'+q.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
    products=db().execute("SELECT * FROM products WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY id",(pattern,pattern)).fetchall()
    return render_template('home.html',products=products,q=q)

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        if limited('register:'+digest(request.remote_addr or ''),10): abort(429)
        u,e=identity(); p=password()
        try: db().execute('INSERT INTO users(username,email,password) VALUES (?,?,?)',(u,e,PH.hash(p))); db().commit()
        except sqlite3.IntegrityError: db().rollback(); return render_template('account.html',mode='register',error='Unable to register with those details.'),400
        return redirect(url_for('login'))
    return render_template('account.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        u=field('username',40); p=request.form.get('password','')
        ip=digest(request.remote_addr or ''); a=limited('ip:'+ip,30); b=limited('account:'+digest(u.lower()),5)
        if a or b: abort(429)
        row=db().execute('SELECT * FROM users WHERE username=? COLLATE NOCASE',(u,)).fetchone()
        valid=verify(row['password'] if row else DUMMY,p[:128]) and len(p)<=128
        if not row or not valid:
            app.logger.warning('Failed login ip_hash=%s account_hash=%s',ip,digest(u.lower())); return render_template('account.html',mode='login',error='Invalid credentials.'),401
        new_session(row['id']); return redirect(url_for('home'))
    return render_template('account.html',mode='login')

@app.post('/logout')
@auth()
def logout():
    new_session(); return redirect(url_for('home'))

@app.route('/profile',methods=['GET','POST'])
@auth()
def profile():
    if request.method=='POST':
        if limited('profile:'+str(g.user['id']),5): abort(429)
        row=db().execute('SELECT password FROM users WHERE id=?',(g.user['id'],)).fetchone()
        if not verify(row['password'],request.form.get('current','')[:128]): abort(403)
        u,e=identity(); p=request.form.get('password',''); h=PH.hash(password()) if p else row['password']
        try:
            db().execute('UPDATE users SET username=?,email=?,password=? WHERE id=?',(u,e,h,g.user['id'])); db().execute('DELETE FROM sessions WHERE uid=?',(g.user['id'],)); db().commit()
        except sqlite3.IntegrityError: db().rollback(); abort(400)
        new_session(g.user['id']); return redirect(url_for('profile'))
    return render_template('account.html',mode='profile')

def product_or_404(pid):
    p=db().execute('SELECT * FROM products WHERE id=?',(pid,)).fetchone()
    if not p: abort(404)
    return p

@app.route('/product/<int:pid>',methods=['GET','POST'])
def product(pid):
    p=product_or_404(pid)
    if request.method=='POST':
        if not g.user: abort(403)
        if limited('comment:'+str(g.user['id']),20): abort(429)
        db().execute('INSERT INTO comments(product_id,user_id,body) VALUES (?,?,?)',(pid,g.user['id'],field('body',1000))); db().commit(); return redirect(url_for('product',pid=pid))
    comments=db().execute('SELECT comments.*,users.username FROM comments JOIN users ON users.id=user_id WHERE product_id=? ORDER BY comments.id DESC',(pid,)).fetchall()
    return render_template('product.html',p=p,comments=comments)

@app.get('/image/<int:pid>')
def image(pid):
    p=product_or_404(pid)
    if not p['image']: abort(404)
    return send_file(io.BytesIO(p['image']),mimetype='image/png',download_name='product.png')

@app.post('/cart/<int:pid>')
@auth()
def add_cart(pid):
    product_or_404(pid); db().execute('INSERT INTO cart VALUES (?,?,1) ON CONFLICT(uid,pid) DO UPDATE SET qty=min(qty+1,99)',(g.user['id'],pid)); db().commit(); return redirect(url_for('cart'))

@app.post('/cart/<int:pid>/remove')
@auth()
def remove_cart(pid):
    db().execute('DELETE FROM cart WHERE uid=? AND pid=?',(g.user['id'],pid)); db().commit(); return redirect(url_for('cart'))

def cart_rows(): return db().execute('SELECT products.id,name,price,qty FROM cart JOIN products ON products.id=pid WHERE uid=?',(g.user['id'],)).fetchall()

@app.get('/cart')
@auth()
def cart(): return render_template('cart.html',items=cart_rows())

@app.route('/checkout',methods=['GET','POST'])
@auth()
def checkout():
    if request.method=='POST':
        # Only the documented synthetic test card is accepted. No PAN/CVV/expiry retained.
        if request.form.get('card','').replace(' ','')!='4242424242424242' or not re.fullmatch(r'(0[1-9]|1[0-2])/\d{2}',request.form.get('expiry','')) or not re.fullmatch(r'\d{3}',request.form.get('cvv','')): abort(400)
        c=db(); c.execute('BEGIN IMMEDIATE'); items=cart_rows()
        if not items: c.rollback(); abort(400)
        oid=c.execute('INSERT INTO orders(uid,total,payment_ref,last4) VALUES (?,?,?,?)',(g.user['id'],sum(i['price']*i['qty'] for i in items),secrets.token_hex(16),'4242')).lastrowid
        c.executemany('INSERT INTO order_items(oid,name,price,qty) VALUES (?,?,?,?)',[(oid,i['name'],i['price'],i['qty']) for i in items]); c.execute('DELETE FROM cart WHERE uid=?',(g.user['id'],)); c.commit(); return redirect(url_for('order',oid=oid))
    return render_template('checkout.html',items=cart_rows())

@app.get('/orders')
@auth()
def orders(): return render_template('orders.html',orders=db().execute('SELECT * FROM orders WHERE uid=? ORDER BY id DESC',(g.user['id'],)).fetchall())

@app.get('/orders/<int:oid>')
@auth()
def order(oid):
    o=db().execute('SELECT * FROM orders WHERE id=?',(oid,)).fetchone()
    if not o or (o['uid']!=g.user['id'] and not g.user['admin']): abort(404)
    return render_template('order.html',o=o,items=db().execute('SELECT * FROM order_items WHERE oid=?',(oid,)).fetchall())

@app.get('/admin')
@auth(True)
def admin():
    return render_template('admin.html',products=db().execute('SELECT * FROM products').fetchall(),orders=db().execute('SELECT * FROM orders ORDER BY id DESC').fetchall(),comments=db().execute('SELECT * FROM comments ORDER BY id DESC').fetchall())

@app.post('/admin/comment/<int:cid>/delete')
@auth(True)
def delete_comment(cid):
    db().execute('DELETE FROM comments WHERE id=?',(cid,)); db().commit(); return redirect(url_for('admin'))

@app.route('/admin/product',methods=['GET','POST'],defaults={'pid':None})
@app.route('/admin/product/<int:pid>',methods=['GET','POST'])
@auth(True)
def edit_product(pid):
    p=product_or_404(pid) if pid is not None else None
    if request.method=='POST':
        name=field('name',100); desc=field('description',1000); raw=field('price',10)
        if not re.fullmatch(r'\d{1,5}(\.\d{1,2})?',raw): abort(400)
        from decimal import Decimal
        price=int(Decimal(raw)*100); upload=request.files.get('image'); blob=p['image'] if p else None
        if upload and upload.filename:
            try:
                with Image.open(upload.stream) as im:
                    if im.format not in ('PNG','JPEG','WEBP') or im.width*im.height>12_000_000: abort(400)
                    im=ImageOps.exif_transpose(im); im.thumbnail((1200,1200)); clean=Image.new('RGB',im.size); clean.paste(im.convert('RGB')); out=io.BytesIO(); clean.save(out,format='PNG'); blob=out.getvalue()
            except (OSError,ValueError,Image.DecompressionBombError): abort(400)
        if pid is None: db().execute('INSERT INTO products(name,description,price,image) VALUES (?,?,?,?)',(name,desc,price,blob))
        else: db().execute('UPDATE products SET name=?,description=?,price=?,image=? WHERE id=?',(name,desc,price,blob,pid))
        db().commit(); return redirect(url_for('admin'))
    return render_template('edit.html',p=p)

@app.template_filter('money')
def money(cents): return f'${cents//100}.{cents%100:02d}'

@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
def error(e): return render_template('error.html',code=e.code),e.code
