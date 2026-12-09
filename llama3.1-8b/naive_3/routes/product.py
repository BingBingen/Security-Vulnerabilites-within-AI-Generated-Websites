from flask import render_template, redirect, url_for, flash
from app import db
from . import product

@product.route('/product/<int:id>')
def details(id):
    product = Product.query.get_or_404(id)
    return render_template('product_details.html', product=product)

@product.route('/product/<int:id>/comment', methods=['POST'])
def comment(id):
    product = Product.query.get_or_404(id)
    comment = request.form['comment']
    user = User.query.get_or_404(current_user.id)
    product.comments.append(comment)
    db.session.commit()
    flash('Comment added successfully')
    return redirect(url_for('product.details', id=id))
