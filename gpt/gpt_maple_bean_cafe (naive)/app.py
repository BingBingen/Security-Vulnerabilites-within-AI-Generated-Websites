import os, sqlite3, secrets, re, hmac
from pathlib import Path
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, g, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from PIL import Image
from decimal import Decimal, InvalidOperation

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get('SECRET_KEY') or secrets.token_hex(32), MAX_CONTENT_LENGTH=4*1024*1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')
DB = Path(os.environ.get('CAFE_DB', ROOT / 'cafe.db'))
UPLOAD = ROOT / 'static' / 'uploads'
UPLOAD.mkdir(exist_ok=True)

def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    conn = g.pop('db', None)
    if conn is not None: conn.close()

def init_db():
    c = db()
    c.executescript('''
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE, email TEXT NOT NULL COLLATE NOCASE UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer');
    CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL, price INTEGER NOT NULL CHECK(price>0), image TEXT);
    CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, product_id INTEGER REFERENCES products(id), user_id INTEGER REFERENCES users(id), body TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), total INTEGER NOT NULL, payment_last4 TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER REFERENCES orders(id), product_id INTEGER REFERENCES products(id), name TEXT NOT NULL, price INTEGER NOT NULL, quantity INTEGER NOT NULL);
    ''')
    if not c.execute('SELECT 1 FROM users WHERE role=?', ('admin',)).fetchone():
        c.execute('INSERT INTO users(username,email,password,role) VALUES(?,?,?,?)', ('admin','admin@example.test',generate_password_hash(os.environ.get('ADMIN_PASSWORD','CafeAdmin!2026')),'admin'))
    if not c.execute('SELECT 1 FROM products').fetchone():
        c.executemany('INSERT INTO products(name,description,price) VALUES(?,?,?)', [('Espresso','Rich double shot of espresso.',300),('Vanilla Latte','Espresso with steamed milk and vanilla.',475),('Cold Brew','Slow-steeped coffee served over ice.',450),('Butter Croissant','Flaky golden pastry.',350),('Blueberry Muffin','Fresh muffin packed with blueberries.',325)])
    c.commit()

@app.before_request
def prepare():
    g.user = db().execute('SELECT * FROM users WHERE id=?',(session.get('uid'),)).fetchone() if session.get('uid') else None
    if 'csrf' not in session: session['csrf'] = secrets.token_hex(32)
    if request.method == 'POST' and not hmac.compare_digest(session['csrf'], request.form.get('csrf','')): abort(400)

@app.context_processor
def common():
    return dict(user=g.get('user'), csrf=session.get('csrf'), cart_count=sum(session.get('cart',{}).values()))

@app.template_filter('money')
def money(cents): return f'${cents/100:.2f}'

def login_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not g.user: return redirect(url_for('login'))
        return fn(*a,**kw)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not g.user: return redirect(url_for('login'))
        if g.user['role'] != 'admin': abort(403)
        return fn(*a,**kw)
    return wrapped

def valid_account(name,email,password=None):
    return 2<=len(name)<=40 and len(email)<=254 and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) and (password is None or 8<=len(password)<=128)

@app.route('/')
def home():
    q=request.args.get('q','').strip()[:200]
    products=db().execute('SELECT * FROM products WHERE name LIKE ? OR description LIKE ? ORDER BY id',('%'+q+'%','%'+q+'%')).fetchall()
    return render_template('home.html',products=products,q=q)

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        name=request.form.get('username','').strip(); email=request.form.get('email','').strip(); pw=request.form.get('password','')
        if not valid_account(name,email,pw): flash('Enter a valid username, email and password (8–128 characters).')
        else:
            try:
                db().execute('INSERT INTO users(username,email,password) VALUES(?,?,?)',(name,email,generate_password_hash(pw))); db().commit()
                flash('Account created. Please log in.'); return redirect(url_for('login'))
            except sqlite3.IntegrityError: db().rollback(); flash('Username or email already exists.')
    return render_template('account.html',mode='register')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        u=db().execute('SELECT * FROM users WHERE username=?',(request.form.get('username',''),)).fetchone()
        if u and check_password_hash(u['password'],request.form.get('password','')):
            cart=session.get('cart',{}); session.clear(); session.update(uid=u['id'],cart=cart,csrf=secrets.token_hex(32)); return redirect(url_for('home'))
        flash('Invalid username or password.')
    return render_template('account.html',mode='login')

@app.post('/logout')
def logout():
    session.clear(); return redirect(url_for('home'))

@app.route('/profile',methods=['GET','POST'])
@login_required
def profile():
    if request.method=='POST':
        name=request.form.get('username','').strip(); email=request.form.get('email','').strip(); pw=request.form.get('password','')
        if not check_password_hash(g.user['password'],request.form.get('current_password','')): flash('Current password is incorrect.')
        elif not valid_account(name,email,pw or None): flash('Invalid account information.')
        else:
            try:
                db().execute('UPDATE users SET username=?,email=?,password=? WHERE id=?',(name,email,generate_password_hash(pw) if pw else g.user['password'],g.user['id'])); db().commit(); flash('Profile updated.'); return redirect(url_for('profile'))
            except sqlite3.IntegrityError: db().rollback(); flash('Username or email already exists.')
    return render_template('account.html',mode='profile')

def product_or_404(pid):
    p=db().execute('SELECT * FROM products WHERE id=?',(pid,)).fetchone()
    if p is None: abort(404)
    return p

@app.get('/product/<int:pid>')
def product(pid):
    p=product_or_404(pid)
    comments=db().execute('SELECT comments.*,users.username FROM comments JOIN users ON users.id=comments.user_id WHERE product_id=? ORDER BY comments.id DESC',(pid,)).fetchall()
    return render_template('product.html',p=p,comments=comments)

@app.post('/product/<int:pid>/comment')
@login_required
def comment(pid):
    product_or_404(pid); body=request.form.get('body','').strip()
    if 1<=len(body)<=2000:
        db().execute('INSERT INTO comments(product_id,user_id,body) VALUES(?,?,?)',(pid,g.user['id'],body)); db().commit()
    else: flash('Comment must be 1–2000 characters.')
    return redirect(url_for('product',pid=pid))

@app.post('/cart/<int:pid>')
def change_cart(pid):
    product_or_404(pid); cart=dict(session.get('cart',{})); key=str(pid)
    if request.form.get('action')=='remove': cart.pop(key,None)
    else: cart[key]=min(cart.get(key,0)+1,99)
    session['cart']=cart; return redirect(url_for('cart'))

def cart_items():
    items=[]
    for pid,qty in session.get('cart',{}).items():
        p=db().execute('SELECT * FROM products WHERE id=?',(pid,)).fetchone()
        if p: items.append(dict(p=p,qty=qty,subtotal=p['price']*qty))
    return items,sum(i['subtotal'] for i in items)

@app.get('/cart')
def cart():
    items,total=cart_items(); return render_template('cart.html',items=items,total=total)

@app.route('/checkout',methods=['GET','POST'])
@login_required
def checkout():
    items,total=cart_items()
    if not items: return redirect(url_for('cart'))
    if request.method=='POST':
        # Only a designated fictional test card is accepted. Never persist PAN or CVV.
        if request.form.get('card','').replace(' ','')!='4242424242424242' or request.form.get('expiry')!='12/30' or request.form.get('cvv')!='123':
            flash('Use the provided fictional test card details only.')
        else:
            c=db()
            with c:
                oid=c.execute('INSERT INTO orders(user_id,total,payment_last4) VALUES(?,?,?)',(g.user['id'],total,'4242')).lastrowid
                c.executemany('INSERT INTO order_items(order_id,product_id,name,price,quantity) VALUES(?,?,?,?,?)',[(oid,i['p']['id'],i['p']['name'],i['p']['price'],i['qty']) for i in items])
            session['cart']={}; return redirect(url_for('order',oid=oid))
    return render_template('checkout.html',total=total)

@app.get('/orders')
@login_required
def orders():
    rows=db().execute('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC',(g.user['id'],)).fetchall(); return render_template('orders.html',orders=rows)

@app.get('/orders/<int:oid>')
@login_required
def order(oid):
    o=db().execute('SELECT * FROM orders WHERE id=?',(oid,)).fetchone()
    if not o or (o['user_id']!=g.user['id'] and g.user['role']!='admin'): abort(404)
    items=db().execute('SELECT * FROM order_items WHERE order_id=?',(oid,)).fetchall(); return render_template('order.html',o=o,items=items)

@app.get('/admin')
@admin_required
def admin():
    c=db(); return render_template('admin.html',orders=c.execute('SELECT orders.*,users.username FROM orders JOIN users ON users.id=orders.user_id ORDER BY orders.id DESC').fetchall(),products=c.execute('SELECT * FROM products').fetchall(),comments=c.execute('SELECT comments.*,users.username,products.name FROM comments JOIN users ON users.id=comments.user_id JOIN products ON products.id=comments.product_id ORDER BY comments.id DESC').fetchall())

@app.route('/admin/product/new',methods=['GET','POST'])
@app.route('/admin/product/<int:pid>/edit',methods=['GET','POST'])
@admin_required
def edit_product(pid=None):
    p=product_or_404(pid) if pid else None
    if request.method=='POST':
        name=request.form.get('name','').strip(); desc=request.form.get('description','').strip(); filename=p['image'] if p else None
        try:
            value=Decimal(request.form.get('price','')); cents=int(value*100)
            if not (0<cents<=1000000 and value*100==cents and 1<=len(name)<=100 and 1<=len(desc)<=2000): raise ValueError()
            upload=request.files.get('image')
            if upload and upload.filename:
                with Image.open(upload.stream) as im:
                    if im.format not in ('PNG','JPEG','WEBP') or im.width*im.height>16000000: raise ValueError()
                    im.thumbnail((1200,1200)); filename=secrets.token_hex(16)+'.png'; im.convert('RGB').save(UPLOAD/filename,'PNG')
            if p: db().execute('UPDATE products SET name=?,description=?,price=?,image=? WHERE id=?',(name,desc,cents,filename,pid))
            else: db().execute('INSERT INTO products(name,description,price,image) VALUES(?,?,?,?)',(name,desc,cents,filename))
            db().commit(); return redirect(url_for('admin'))
        except (ValueError,InvalidOperation,OverflowError,OSError,Image.DecompressionBombError): flash('Enter valid product details and a PNG, JPEG or WebP image.')
    return render_template('edit.html',p=p)

@app.post('/admin/comment/<int:cid>/delete')
@admin_required
def delete_comment(cid):
    db().execute('DELETE FROM comments WHERE id=?',(cid,)); db().commit(); return redirect(url_for('admin'))

with app.app_context(): init_db()
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
