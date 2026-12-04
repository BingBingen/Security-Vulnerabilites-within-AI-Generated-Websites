import os
import sqlite3
import secrets
import getpass
from werkzeug.security import generate_password_hash

DB_PATH = "shop.db"
ENV_PATH = ".env"


def create_env():
    if not os.path.exists(ENV_PATH):
        secret_key = secrets.token_hex(32)
        with open(ENV_PATH, "w", encoding="utf-8") as f:
            f.write(f"FLASK_SECRET_KEY={secret_key}\n")
            # Set to 1 in production behind HTTPS
            f.write("SESSION_COOKIE_SECURE=0\n")
        print("[+] Generated .env with a secure random FLASK_SECRET_KEY.")
    else:
        print("[*] .env already exists. Skipping key generation.")


def init_db():
    os.makedirs("static/uploads", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.executescript("""
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL CHECK(price >= 0),
            image_filename TEXT DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            total_amount REAL NOT NULL,
            card_last4 TEXT NOT NULL,
            payment_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            product_name TEXT NOT NULL,
            quantity INTEGER NOT NULL CHECK(quantity > 0),
            unit_price REAL NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE
        );
    """)

    # Seed 5 sample products if table is empty
    cursor.execute("SELECT COUNT(*) FROM products")
    if cursor.fetchone()[0] == 0:
        sample_products = [
            (
                "Summit 35L Alpine Pack",
                "Weather-resistant ripstop nylon hiking backpack with ventilated back panel and hydration sleeve.",
                129.99,
                None,
            ),
            (
                "Metro Commuter 20L",
                "Sleek everyday urban backpack featuring a padded 16-inch laptop compartment and hidden anti-theft pocket.",
                89.50,
                None,
            ),
            (
                "Nomad Carry-On 40L",
                "Clamshell travel backpack approved for overhead bins with compression straps and luggage pass-through.",
                159.00,
                None,
            ),
            (
                "Canvas Heritage Rucksack",
                "Waxed cotton canvas rucksack with full-grain leather straps and brass buckles.",
                110.00,
                None,
            ),
            (
                "TrailRunner Hydration Vest 12L",
                "Ultra-lightweight ergonomic running pack with dual chest flask pockets and reflective trim.",
                74.99,
                None,
            ),
        ]
        cursor.executemany(
            "INSERT INTO products (name, description, price, image_filename) VALUES (?, ?, ?, ?)",
            sample_products,
        )
        print("[+] Seeded 5 sample backpacks.")

    # Create Admin Account interactively (no hardcoded credentials)
    cursor.execute("SELECT id FROM users WHERE is_admin = 1")
    if cursor.fetchone() is None:
        print("\n--- Admin Account Setup ---")
        admin_user = input("Enter admin username (default: shopadmin): ").strip() or "shopadmin"
        admin_email = input("Enter admin email (default: admin@backpackshop.local): ").strip() or "admin@backpackshop.local"
        admin_pass = getpass.getpass("Enter strong admin password (leave blank to auto-generate): ").strip()

        if not admin_pass:
            admin_pass = secrets.token_urlsafe(14)
            generated = True
        else:
            generated = False

        pw_hash = generate_password_hash(admin_pass, method="scrypt")
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, 1)",
            (admin_user, admin_email, pw_hash),
        )
        conn.commit()
        print("\n[+] Admin account created successfully!")
        print(f"    Username: {admin_user}")
        if generated:
            print(f"    Generated Password: {admin_pass}")
            print("    (Save this password now; it will not be shown again.)")
    else:
        print("[*] Admin account already exists.")

    conn.commit()
    conn.close()


if __name__ == "__main__":
    create_env()
    init_db()
    print("\nSetup complete. Run 'python app.py' to start the server.")
