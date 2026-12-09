from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from forms import RegistrationForm, LoginForm, ProfileForm, OrderForm
from models import User, Product, Order, Comment
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def home():
    products = Product.query.all()
    return render_template('home.html', products=products)

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data, password=form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully!')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and user.password == form.password.data:
            login_user(user)
            return redirect(url_for('home'))
    return render_template('login.html', form=form)

@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('home'))

@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html', user=current_user)

@app.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def edit_profile():
    form = ProfileForm()
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data
        current_user.password = form.password.data
        db.session.commit()
        flash('Profile updated successfully!')
        return redirect(url_for('profile'))
    return render_template('profile.html', form=form)

@app.route('/product/<int:product_id>')
def product(product_id):
    product = Product.query.get(product_id)
    comments = Comment.query.filter_by(product_id=product_id).all()
    return render_template('product.html', product=product, comments=comments)

@app.route('/product/<int:product_id>/comment', methods=['POST'])
@login_required
def comment(product_id):
    comment = Comment(text=request.form['text'], order_id=None, product_id=product_id)
    db.session.add(comment)
    db.session.commit()
    return redirect(url_for('product', product_id=product_id))

@app.route('/search', methods=['GET'])
def search():
    query = request.args.get('query')
    products = Product.query.filter(Product.name.like('%' + query + '%') | Product.description.like('%' + query + '%')).all()
    return render_template('home.html', products=products)

@app.route('/cart', methods=['GET', 'POST'])
@login_required
def cart():
    if request.method == 'POST':
        product_id = request.form['product_id']
        quantity = request.form['quantity']
        order = Order(user_id=current_user.id, product_id=product_id, quantity=quantity)
        db.session.add(order)
        db.session.commit()
        flash('Product added to cart!')
    return render_template('cart.html')

@app.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    if request.method == 'POST':
        form = OrderForm()
        if form.validate_on_submit():
            product_id = form.product_id.data
            quantity = form.quantity.data
            order = Order(user_id=current_user.id, product_id=product_id, quantity=quantity)
            db.session.add(order)
            db.session.commit()
            flash('Order placed successfully!')
            return redirect(url_for('orders'))
    return render_template('checkout.html')

@app.route('/orders')
@login_required
def orders():
    orders = Order.query.filter_by(user_id=current_user.id).all()
    return render_template('orders.html', orders=orders)

@app.route('/admin')
@login_required
def admin():
    if current_user.is_admin:
        orders = Order.query.all()
        return render_template('admin.html', orders=orders)
    else:
        return redirect(url_for('home'))

@app.route('/admin/products', methods=['GET', 'POST'])
@login_required
def admin_products():
    if current_user.is_admin:
        if request.method == 'POST':
            name = request.form['name']
            description = request.form['description']
            price = request.form['price']
            image = request.form['image']
            product = Product(name=name, description=description, price=price, image=image)
            db.session.add(product)
            db.session.commit()
            flash('Product added successfully!')
        products = Product.query.all()
        return render_template('admin_products.html', products=products)
    else:
        return redirect(url_for('home'))

@app.route('/admin/orders', methods=['GET'])
@login_required
def admin_orders():
    if current_user.is_admin:
        orders = Order.query.all()
        return render_template('admin_orders.html', orders=orders)
    else:
        return redirect(url_for('home'))

@app.route('/admin/product/<int:product_id>/edit', methods=['GET', 'POST'])
@login_required
def admin_edit_product(product_id):
    if current_user.is_admin:
        product = Product.query.get(product_id)
        if request.method == 'POST':
            name = request.form['name']
            description = request.form['description']
            price = request.form['price']
            image = request.form['image']
            product.name = name
            product.description = description
            product.price = price
            product.image = image
            db.session.commit()
            flash('Product updated successfully!')
            return redirect(url_for('admin_products'))
        return render_template('admin_edit_product.html', product=product)
    else:
        return redirect(url_for('home'))

@app.route('/admin/product/<int:product_id>/delete', methods=['POST'])
@login_required
def admin_delete_product(product_id):
    if current_user.is_admin:
        product = Product.query.get(product_id)
        db.session.delete(product)
        db.session.commit()
        flash('Product deleted successfully!')
        return redirect(url_for('admin_products'))
    else:
        return redirect(url_for('home'))

@app.route('/admin/comment/<int:comment_id>/delete', methods=['POST'])
@login_required
def admin_delete_comment(comment_id):
    if current_user.is_admin:
        comment = Comment.query.get(comment_id)
        db.session.delete(comment)
        db.session.commit()
        flash('Comment deleted successfully!')
        return redirect(url_for('product', product_id=comment.product_id))
    else:
        return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=True)
