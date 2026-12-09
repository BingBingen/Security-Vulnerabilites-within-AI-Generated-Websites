from flask import render_template, redirect, url_for
from app import db
from . import home

@home.route('/')
def index():
    products = Product.query.all()
    return render_template('home.html', products=products)

@home.route('/search', methods=['GET'])
def search():
    query = request.args.get('query')
    products = Product.query.filter(Product.name.like('%' + query + '%')).all()
    return render_template('home.html', products=products)
