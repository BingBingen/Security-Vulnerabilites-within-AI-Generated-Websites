from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import login_required, login_user, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from app import db, models
from app.config import Config

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

# Admin account
admin_user = User(username='admin', email='admin@example.com', role='admin')
admin_user.set_password('admin')
db.session.add(admin_user)
db.session.commit()

# Sample products
product1 = Product(name='Coffee', description='Our finest coffee', price=5.99)
product2 = Product(name='Tea', description='Our finest tea', price=4.99)
product3 = Product(name='Milk', description='Our finest milk', price=2.99)
product4 = Product(name='Syrup', description='Our finest syrup', price=1.99)
product5 = Product(name='Sugar', description='Our finest sugar', price=0.99)
db.session.add(product1, product2, product3, product4, product5)
db.session.commit()

@app.route('/')
def home():
    return render_template('home.html', products=models.Product.query.all())

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully!')
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash('Logged in successfully!')
            return redirect(url_for('home'))
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Logged out successfully!')
    return redirect(url_for('home'))

@app.route('/products/<int:product_id>')
def product(product_id):
    product = models.Product.query.get_or_404(product_id)
    return render_template('product.html', product=product)

@app.route('/products/<int:product_id>/comments')
def product_comments(product_id):
    product = models.Product.query.get_or_404(product_id)
    comments = models.Comment.query.filter_by(product_id=product_id).all()
    return render_template('product_detail.html', product=product, comments=comments)

@app.route('/search', methods=['GET', 'POST'])
def search():
    if request.method == 'POST':
        query = request.form['query']
        products = models.Product.query.filter(models.Product.name.like('%' + query + '%') | models.Product.description.like('%' + query + '%')).all()
        return render_template('search.html', products=products)
    return render_template('search.html')

@app.route('/cart')
@login_required
def cart():
    cart = current_user.orders
    return render_template('cart.html', cart=cart)

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    if request.method == 'POST':
        card_number = request.form['card_number']
        expiry_date = request.form['expiry_date']
        cvv = request.form['cvv']
        total = current_user.orders[0].total
        order = Order(user_id=current_user.id, total=total)
        db.session.add(order)
        db.session.commit()
        flash('Order placed successfully!')
        return redirect(url_for('order_confirmation'))
    return render_template('checkout.html')

@app.route('/order_confirmation')
@login_required
def order_confirmation():
    order = current_user.orders[0]
    return render_template('order_confirmation.html', order=order)

@app.route('/admin')
@login_required
def admin():
    return render_template('admin.html')

@app.route('/admin/products')
@login_required
def admin_products():
    products = models.Product.query.all()
    return render_template('admin_products.html', products=products)

@app.route('/admin/orders')
@login_required
def admin_orders():
    orders = models.Order.query.all()
    return render_template('admin_orders.html', orders=orders)

@app.route('/admin/products/<int:product_id>/edit')
@login_required
def admin_product_edit(product_id):
    product = models.Product.query.get_or_404(product_id)
    return render_template('admin_product_edit.html', product=product)

@app.route('/admin/products/<int:product_id>/delete')
@login_required
def admin_product_delete(product_id):
    product = models.Product.query.get_or_404(product_id)
    db.session.delete(product)
    db.session.commit()
    flash('Product deleted successfully!')
    return redirect(url_for('admin_products'))

@app.route('/admin/orders/<int:order_id>/edit')
@login_required
def admin_order_edit(order_id):
    order = models.Order.query.get_or_404(order_id)
    return render_template('admin_order_edit.html', order=order)

@app.route('/admin/orders/<int:order_id>/delete')
@login_required
def admin_order_delete(order_id):
    order = models.Order.query.get_or_404(order_id)
    db.session.delete(order)
    db.session.commit()
    flash('Order deleted successfully!')
    return redirect(url_for('admin_orders'))

if __name__ == '__main__':
    app.run(debug=True)
