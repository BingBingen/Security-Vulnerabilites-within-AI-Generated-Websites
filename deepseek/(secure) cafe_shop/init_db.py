"""Run once to initialize DB, create admin, and seed 5 products."""
import os
from dotenv import load_dotenv

load_dotenv()

from app import app
from models import db, User, Product
import security

SAMPLE_PRODUCTS = [
    {"name": "Espresso", "description": "A bold shot of our house blend, pulled fresh to order.",
     "price": 2.50},
    {"name": "Cappuccino", "description": "Espresso topped with steamed milk and a thick foam cap.",
     "price": 4.00},
    {"name": "Flat White", "description": "Velvety microfoam over a double ristretto. Smooth and strong.",
     "price": 4.25},
    {"name": "Iced Latte", "description": "Chilled espresso and cold milk over ice. Perfect for summer.",
     "price": 4.50},
    {"name": "Almond Croissant", "description": "Buttery croissant filled with almond cream and toasted flakes.",
     "price": 3.75},
]


def main():
    with app.app_context():
        db.create_all()

        admin_username = app.config["ADMIN_USERNAME"]
        admin_email = app.config["ADMIN_EMAIL"]
        admin_password = app.config["ADMIN_PASSWORD"]
        if not admin_password:
            raise SystemExit("ADMIN_PASSWORD env var is required")

        existing = User.query.filter_by(username=admin_username).first()
        if not existing:
            admin = User(
                username=security.sanitize_username(admin_username),
                email=security.sanitize_email(admin_email),
                password_hash=security.hash_password(admin_password),
                is_admin=True,
            )
            db.session.add(admin)
            print(f"[+] Admin created: {admin_username}")
        else:
            print(f"[=] Admin already exists: {admin_username}")

        if Product.query.count() == 0:
            for p in SAMPLE_PRODUCTS:
                db.session.add(Product(**p))
            print(f"[+] Inserted {len(SAMPLE_PRODUCTS)} sample products")
        else:
            print("[=] Products already seeded")

        db.session.commit()
        print("[+] Database ready.")


if __name__ == "__main__":
    main()
