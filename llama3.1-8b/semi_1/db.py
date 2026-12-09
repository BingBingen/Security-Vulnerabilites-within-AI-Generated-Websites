from app import db
from config import Config

def create_tables():
    with app.app_context():
        db.create_all()

def populate_database():
    admin = User.query.filter_by(username=Config.ADMIN_USERNAME).first()
    if not admin:
        admin = User(username=Config.ADMIN_USERNAME, email='admin@example.com', password=Config.ADMIN_PASSWORD)
        db.session.add(admin)
        db.session.commit()
    products = Product.query.all()
    if not products:
        products = [
            Product(name='Product 1', description='This is product 1', price=10.99, image='image1.jpg'),
            Product(name='Product 2', description='This is product 2', price=5.99, image='image2.jpg'),
            Product(name='Product 3', description='This is product 3', price=7.99, image='image3.jpg'),
            Product(name='Product 4', description='This is product 4', price=9.99, image='image4.jpg'),
            Product(name='Product 5', description='This is product 5', price=12.99, image='image5.jpg'),
        ]
        db.session.add_all(products)
        db.session.commit()
