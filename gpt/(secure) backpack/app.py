import os, sqlite3, secrets, hashlib, time, re, io, logging
from pathlib import Path
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, render_template, abort, flash, send_file
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from PIL import Image, ImageOps

ROOT = Path(__file__).resolve().parent
os.umask(0o077)
INSTANCE = ROOT / 'instance'
INSTANCE.mkdir(exist_ok=True)
DB = INSTANCE / 'shop.sqlite3'
ph = PasswordHasher()
app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get('SHOP_SECRET') or (INSTANCE/'secret').read_text().strip() if (INSTANCE/'secret').exists() else os.environ.get('SHOP_SECRET'), SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', MAX_CONTENT_LENGTH=5*1024*1024, TRUSTED_HOSTS=['localhost','127.0.0.1'], DEBUG=False)
Image.MAX_IMAGE_PIXELS = 12_000_000
logging.basicConfig(level=logging.INFO)

def db():
    if 'db' not in g:
        g.db=sqlite3.connect(DB, timeout=10)
        g.db.row_factory=sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

@app.teardown_appcontext
def close(exc):
    if 'db' in g: g.db.close()

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def csrf():
    if 'csrf' not in session: session['csrf']=secrets.token_urlsafe(32)
    return session['csrf']
app.jinja_env.globals['csrf']=csrf

@app.before_request
def guard():
    g.user=None
    token=session.get('auth')
    if token:
        g.user=db().execute('SELECT users.* FROM users JOIN sessions ON users.id=sessions.uid WHERE token=? AND expires>?',(digest(token),int(time.time()))).fetchone()
        if not g.user: session.clear()
    if request.method=='POST':
        expected=session.get('csrf','')
        if not expected or not secrets.compare_digest(expected,request.form.get('csrf','')): abort(400)

@app.after_request
def headers(r):
    r.headers.update({'Content-Security-Policy':"default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",'X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Strict-Transport-Security':'max-age=31536000','Referrer-Policy':'no-referrer','Cache-Control':'no-store','Permissions-Policy':'camera=(), microphone=(), geolocation=()'})
    return r

def require(admin=False):
    def deco(fn):
        @wraps(fn)
        def wrapped(*a,**kw):
            if not g.user: return redirect(url_for('login'))
            if admin and g.user['role']!='admin': abort(403)
            return fn(*a,**kw)
        return wrapped
    return deco

def start(uid):
    if session.get('auth'): db().execute('DELETE FROM sessions WHERE token=?',(digest(session['auth']),))
    session.clear()
    token=secrets.token_urlsafe(32)
    db().execute('INSERT INTO sessions VALUES (?,?,?)',(digest(token),uid,int(time.time())+28800))
    db().commit(); session['auth']=token; csrf()

def field(name,limit):
    v=request.form.get(name,'').strip()
    if not v or len(v)>limit or any(ord(c)<32 for c in v): abort(400)
    return v

def identity():
    u,e=field('username',40),field('email',254).lower()
    if not re.fullmatch(r'[\w.-]{3,40}',u) or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',e): abort(400)
    return u,e

def password():
    p=request.form.get('password','')
    if not 12<=len(p)<=128: abort(400)
    return ph.hash(p)

def verify(h,p):
    try: return len(p)<=128 and ph.verify(h,p)
    except VerificationError: return False

@app.route('/')
def home():
    q=request.args.get('q','')[:100]
    rows=db().execute('SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY id',('%'+q+'%','%'+q+'%')).fetchall()
    return render_template('home.html',products=rows,q=q)

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        u,e=identity(); h=password()
        try:
            db().execute("INSERT INTO users(username,email,password,role) VALUES (?,?,?,'customer')",(u,e,h)); db().commit()
        except sqlite3.IntegrityError: flash('Registration unavailable.'); return redirect(url_for('register'))
        return redirect(url_for('login'))
    return render_template('account.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        name=field('username',254).lower(); now=int(time.time()); ip=request.remote_addr or 'unknown'
        keys=['ip:'+digest(ip),'account:'+digest(name)]
        c=db(); c.execute('BEGIN IMMEDIATE'); c.execute('DELETE FROM attempts WHERE ts<?',(now-900,))
        if any(c.execute('SELECT count(*) FROM attempts WHERE key=?',(k,)).fetchone()[0]>=10 for k in keys): c.commit(); abort(429)
        c.executemany('INSERT INTO attempts VALUES (?,?)',[(k,now) for k in keys]); c.commit()
        user=c.execute('SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE',(name,name)).fetchone()
        dummy=(INSTANCE/'dummy').read_text().strip()
        ok=verify(user['password'] if user else dummy,request.form.get('password',''))
        if user and ok: start(user['id']); return redirect(url_for('home'))
        app.logger.warning('Failed login account_hash=%s',digest(name)); flash('Invalid credentials.')
    return render_template('account.html',mode='login')

@app.post('/logout')
@require()
def logout():
    db().execute('DELETE FROM sessions WHERE token=?',(digest(session['auth']),)); db().commit(); session.clear(); return redirect(url_for('home'))

@app.route('/profile',methods=['GET','POST'])
@require()
def profile():
    if request.method=='POST':
        if not verify(g.user['password'],request.form.get('current','')): abort(403)
        u,e=identity(); h=password() if request.form.get('password') else g.user['password']; uid=g.user['id']
        try:
            db().execute('UPDATE users SET username=?,email=?,password=? WHERE id=?',(u,e,h,uid)); db().execute('DELETE FROM sessions WHERE uid=?',(uid,)); db().commit()
        except sqlite3.IntegrityError: db().rollback(); flash('Profile unavailable.'); return redirect(url_for('profile'))
        start(uid); flash('Profile updated.'); return redirect(url_for('profile'))
    return render_template('account.html',mode='profile')

def product(pid):
    p=db().execute('SELECT * FROM products WHERE id=?',(pid,)).fetchone()
    if not p: abort(404)
    return p

@app.route('/products/<int:pid>')
def detail(pid):
    return render_template('product.html',p=product(pid),comments=db().execute('SELECT comments.*,users.username FROM comments JOIN users ON users.id=comments.uid WHERE pid=? ORDER BY comments.id DESC',(pid,)).fetchall())

@app.post('/products/<int:pid>/comment')
@require()
def comment(pid):
    product(pid); db().execute('INSERT INTO comments(pid,uid,body) VALUES (?,?,?)',(pid,g.user['id'],field('body',1000))); db().commit(); return redirect(url_for('detail',pid=pid))

@app.get('/products/<int:pid>/image')
def image(pid):
    p=product(pid)
    if not p['image']: abort(404)
    return send_file(io.BytesIO(p['image']),mimetype='image/png',download_name='backpack.png')

@app.post('/cart/<int:pid>')
@require()
def add(pid):
    product(pid); c=db(); c.execute('INSERT INTO cart VALUES (?,?,1) ON CONFLICT(uid,pid) DO UPDATE SET qty=min(qty+1,99)',(g.user['id'],pid)); c.commit(); return redirect(url_for('cart'))

@app.post('/cart/<int:pid>/remove')
@require()
def remove(pid):
    db().execute('DELETE FROM cart WHERE uid=? AND pid=?',(g.user['id'],pid)); db().commit(); return redirect(url_for('cart'))

def cart_rows(): return db().execute('SELECT products.*,cart.qty FROM cart JOIN products ON products.id=cart.pid WHERE uid=?',(g.user['id'],)).fetchall()
@app.get('/cart')
@require()
def cart(): return render_template('cart.html',rows=cart_rows())

@app.route('/checkout',methods=['GET','POST'])
@require()
def checkout():
    if request.method=='POST':
        card=request.form.get('card','').replace(' ',''); expiry=request.form.get('expiry',''); cvv=request.form.get('cvv','')
        if not re.fullmatch(r'[0-9]{13,19}',card) or not re.fullmatch(r'(0[1-9]|1[0-2])/[0-9]{2}',expiry) or not re.fullmatch(r'[0-9]{3,4}',cvv): abort(400)
        c=db(); c.execute('BEGIN IMMEDIATE'); rows=cart_rows()
        if not rows: c.rollback(); abort(400)
        total=sum(r['price']*r['qty'] for r in rows)
        oid=c.execute('INSERT INTO orders(uid,total,last4,expiry,reference) VALUES (?,?,?,?,?)',(g.user['id'],total,card[-4:],expiry,secrets.token_hex(16))).lastrowid
        c.executemany('INSERT INTO items VALUES (?,?,?,?)',[(oid,r['name'],r['price'],r['qty']) for r in rows]); c.execute('DELETE FROM cart WHERE uid=?',(g.user['id'],)); c.commit(); session.pop('csrf',None); return redirect(url_for('order',oid=oid))
    return render_template('checkout.html',rows=cart_rows())

@app.get('/orders')
@require()
def orders(): return render_template('orders.html',rows=db().execute('SELECT * FROM orders WHERE uid=? ORDER BY id DESC',(g.user['id'],)).fetchall())
@app.get('/orders/<int:oid>')
@require()
def order(oid):
    o=db().execute('SELECT * FROM orders WHERE id=?',(oid,)).fetchone()
    if not o or (o['uid']!=g.user['id'] and g.user['role']!='admin'): abort(404)
    return render_template('order.html',o=o,items=db().execute('SELECT * FROM items WHERE oid=?',(oid,)).fetchall())

@app.get('/admin')
@require(True)
def admin():
    return render_template('admin.html',products=db().execute('SELECT * FROM products').fetchall(),orders=db().execute('SELECT orders.*,users.username FROM orders JOIN users ON users.id=orders.uid ORDER BY orders.id DESC').fetchall(),comments=db().execute('SELECT * FROM comments').fetchall())

@app.route('/admin/product',defaults={'pid':None},methods=['GET','POST'])
@app.route('/admin/product/<int:pid>',methods=['GET','POST'])
@require(True)
def edit(pid):
    p=product(pid) if pid else None
    if request.method=='POST':
        name,desc=field('name',100),field('description',2000); raw=field('price',12)
        if not re.fullmatch(r'[0-9]{1,6}(\.[0-9]{1,2})?',raw): abort(400)
        from decimal import Decimal
        price=int(Decimal(raw)*100)
        if price<=0: abort(400)
        blob=p['image'] if p else None; upload=request.files.get('image')
        if upload and upload.filename:
            try:
                with Image.open(upload.stream) as im:
                    if im.format not in ('PNG','JPEG','WEBP') or im.width*im.height>12_000_000: abort(400)
                    im=ImageOps.exif_transpose(im).convert('RGB'); im.thumbnail((1200,1200)); clean=Image.new('RGB',im.size); clean.paste(im); out=io.BytesIO(); clean.save(out,format='PNG'); blob=out.getvalue()
            except (OSError,ValueError,Image.DecompressionBombError): abort(400)
        if pid: db().execute('UPDATE products SET name=?,description=?,price=?,image=? WHERE id=?',(name,desc,price,blob,pid))
        else: db().execute('INSERT INTO products(name,description,price,image) VALUES (?,?,?,?)',(name,desc,price,blob))
        db().commit(); return redirect(url_for('admin'))
    return render_template('edit.html',p=p)

@app.post('/admin/comment/<int:cid>/delete')
@require(True)
def delete_comment(cid):
    db().execute('DELETE FROM comments WHERE id=?',(cid,)); db().commit(); return redirect(url_for('admin'))

@app.template_filter('money')
def money(cents): return f'${cents/100:,.2f}'

if __name__=='__main__':
    if not app.secret_key or not DB.exists(): raise SystemExit('Run python setup_shop.py first')
    app.run(host='127.0.0.1',port=5001,ssl_context='adhoc',debug=False)
