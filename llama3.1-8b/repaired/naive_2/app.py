from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, UserMixin, login_required, login_user, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from app.config import Config
from app.models import db, User, Product

app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

# Create the database tables
with app.app_context():
    db.create_all()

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

# Login Manager
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Routes
from app.routes import *

if __name__ == '__main__':
    app.run(debug=True)
