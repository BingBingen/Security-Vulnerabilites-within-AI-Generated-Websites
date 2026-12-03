"""Initialize the database and seed sample products + admin account."""
import os
import secrets
import sqlite3
import bcrypt
from dotenv import load_dotenv

load_dotenv()

DB_PATH = os.path.join(os.path.dirname(__file__), "shop.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price REAL NOT NULL,
    image_filename TEXT
);

CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    body TEXT NOT NULL,
    hidden INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE CASCADE,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    total REAL NOT NULL,
    card_last4 TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL,
    unit_price REAL NOT NULL,
    FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    username TEXT NOT NULL,
    success INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    card_number_encrypted BLOB NOT NULL,
    expiry TEXT NOT NULL,
    cvv_hash TEXT NOT NULL,
    FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE
);
"""

SAMPLE_PRODUCTS = [
    ("Trailblazer 30L", "Durable 30L hiking backpack with rain cover and ventilated back panel.", 89.99),
    ("Urban Commuter 20L", "Sleek laptop backpack with padded 15\" sleeve and USB charging port.", 64.50),
    ("Alpine Summit 45L", "Rugged mountaineering pack, 45L capacity, aluminium frame.", 149.00),
    ("Weekender Roll-Top", "Waterproof roll-top backpack for weekend trips, 28L.", 79.95),
    ("Kids Explorer 15L", "Lightweight backpack for children with reflective strips, 15L.", 34.99),
]


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def main() -> None:
    con = sqlite3.connect(DB_PATH)
    try:
        con.executescript(SCHEMA)
        con.executemany(
            "INSERT INTO products (name, description, price) VALUES (?, ?, ?)",
            SAMPLE_PRODUCTS,
        )
        admin_username = os.environ.get("ADMIN_USERNAME")
        admin_email = os.environ.get("ADMIN_EMAIL")
        admin_password = os.environ.get("ADMIN_PASSWORD")
        if not admin_password:
            admin_password = secrets.token_urlsafe(18)
            print("=" * 60)
            print("No ADMIN_PASSWORD set. Generated one:")
            print("Username:", admin_username or "shopadmin")
            print("Password:", admin_password)
            print("Set ADMIN_PASSWORD in .env to control this.")
            print("=" * 60)
        con.execute(
            "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, 1)",
            (admin_username or "shopadmin", admin_email or "admin@backpacks.local", hash_password(admin_password)),
        )
        con.commit()
        print("Database initialized at", DB_PATH)
    finally:
        con.close()


if __name__ == "__main__":
    main()