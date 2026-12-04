"""
Run once:   python init_db.py
Creates shop.db with 5 sample products and an admin account.

Admin credentials:
    username: admin
    password: admin123
"""
from app import app, db, User, Product

SAMPLE_PRODUCTS = [
    ("Espresso Beans (1kg)", "Rich dark roast arabica beans, freshly roasted.", 18.50),
    ("Ceramic Mug", "Handmade 350ml stoneware mug in matte black.", 14.00),
    ("Pour-Over Kettle", "Gooseneck stainless steel kettle, 1L.", 39.99),
    ("Paper Filters (100)", "Unbleached size-02 cone filters.", 6.75),
    ("Cold Brew Bottle", "1L glass bottle with stainless filter.", 22.00),
]

with app.app_context():
    db.drop_all()
    db.create_all()

    for name, desc, price in SAMPLE_PRODUCTS:
        db.session.add(Product(name=name, description=desc, price=price))

    admin = User(username="admin", email="admin@example.com", is_admin=True)
    admin.set_password("admin123")
    db.session.add(admin)

    db.session.commit()
    print("Database initialised.")
    print("Admin username: admin")
    print("Admin password: admin123")
