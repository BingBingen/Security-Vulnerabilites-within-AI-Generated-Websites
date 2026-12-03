import os
import sqlite3
from datetime import datetime, timezone
from security import hash_password

DATABASE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nebula_brews.db")


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(admin_username: str, admin_email: str, admin_password: str):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            session_version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price_cents INTEGER NOT NULL CHECK(price_cents >= 0),
            image_filename TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            total_cents INTEGER NOT NULL CHECK(total_cents >= 0),
            encrypted_card_number TEXT NOT NULL,
            encrypted_expiry TEXT NOT NULL,
            card_last4 TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            product_name_snapshot TEXT NOT NULL,
            unit_price_cents INTEGER NOT NULL,
            quantity INTEGER NOT NULL CHECK(quantity > 0),
            FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL
        );
        """
    )

    # Seed Admin User if not present
    existing_admin = cursor.execute("SELECT id FROM users WHERE is_admin = 1 LIMIT 1").fetchone()
    if not existing_admin:
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            INSERT INTO users (username, email, password_hash, is_admin, session_version, created_at)
            VALUES (?, ?, ?, 1, 1, ?)
            """,
            (admin_username, admin_email, hash_password(admin_password), now),
        )

    # Seed 5 Space-Themed Cafe Products if products table is empty
    product_count = cursor.execute("SELECT COUNT(*) AS cnt FROM products").fetchone()["cnt"]
    if product_count == 0:
        now = datetime.now(timezone.utc).isoformat()
        sample_products = [
            (
                "Nebula Nitro Cold Brew",
                "Velvety dark-roast cold brew infused with nitrogen and swirling edible iridescent stardust.",
                575,
                None,
                now,
            ),
            (
                "Event Horizon Espresso",
                "A dense, gravity-defying double ristretto pulled from Ethiopian Yirgacheffe beans with dark cocoa notes.",
                425,
                None,
                now,
            ),
            (
                "Saturn Ring Matcha Latte",
                "Ceremonial Uji matcha layered over oat milk and crowned with a toasted coconut-caramel halo.",
                650,
                None,
                now,
            ),
            (
                "Supernova Cinnamon Roll",
                "Warm brioche spiral glazed with vanilla bean frosting and a spark of spiced meteor sugar.",
                495,
                None,
                now,
            ),
            (
                "Zero-Gravity Moon Croissant",
                "Flaky 27-layer charcoal-infused pastry filled with whipped mascarpone and blackberry compote.",
                550,
                None,
                now,
            ),
        ]
        cursor.executemany(
            """
            INSERT INTO products (name, description, price_cents, image_filename, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            sample_products,
        )

    conn.commit()
    conn.close()

