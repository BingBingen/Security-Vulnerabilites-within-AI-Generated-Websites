from flask import render_template, redirect, url_for
from app import db
from . import admin

@admin.route('/admin')
def admin_panel():
    orders = Order.query.all()
    return render_template('admin.html', orders=orders)

@admin.route('/admin/order/<int:id>/edit', methods=['GET', 'POST'])
def edit_order(id):
    order = Order.query.get_or_404(id)
    if request.method == 'POST':
        order.status = request.form['status']
        db.session.commit()
        flash('Order updated successfully')
        return redirect(url_for('admin.admin_panel'))
    return render_template('admin_order_edit.html', order=order)

@admin.route('/admin/product/<int:id>/edit', methods=['GET', 'POST'])
def edit_product(id):
    product = Product.query.get_or_404(id)
    if request.method == 'POST':
        product.name = request.form['name']
        product.description = request.form['description']
        product.price = request.form['price']
        db.session.commit()
        flash('Product updated successfully')
        return redirect(url_for('admin.admin_panel'))
    return render_template('admin_product_edit.html', product=product)
