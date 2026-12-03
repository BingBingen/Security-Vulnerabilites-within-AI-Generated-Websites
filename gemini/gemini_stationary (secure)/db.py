import os
import sqlite3
from datetime import datetime, timezone

from flask import g

from security import hash_password

SAMPLE_PRODUCTS = [
    (
        "Paper & Nib Brass Fountain Pen",
        "Solid machined raw brass fountain pen fitted with a smooth German iridium medium nib. Develops a rich patina over years of daily journaling.",
        4800,
    ),
    (
        "A5 Tomoe River Dotted Notebook",
        "Lay-flat Smyth-sewn hardcover notebook with 192 pages of 68gsm fountain-pen-friendly cream paper, numbered pages, and dual ribbon markers.",
        2650,
    ),
    (
        "Kyoto Washi Masking Tape Set (6 Rolls)",
        "Handcrafted Japanese rice paper tapes in botanical indigo, terracotta, and gold foil patterns. Tears cleanly by hand and repositions without residue.",
        1600,
    ),
    (
        "Solid Architectural Brass Ruler (15 cm)",
        "Precision-engraved millimeter and inch markings on heavy-gauge solid brass with a beveled ink edge to prevent smudging.",
        1900,
    ),
    (
        "Archival Micro-Tip Gel Pen Bundle (5 Colors)",
        "0.38mm waterproof, fade-resistant pigment gel pens in Sumi Black, Sepia, Forest Moss, Slate Blue, and Burgundy.",
        1450,
    ),
]


def get_db(db_path: str) -> sqlite3.Connection:
    if "db" not in g:
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        g.db = conn
    return g.db


def close_db(e=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path: str) -> None:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")

    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            user_id INTEGER NULL,
            csrf_token TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            last_active_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            identifier TEXT NOT NULL,
            attempted_at INTEGER NOT NULL,
            reason TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip_address, attempted_at);
        CREATE INDEX IF NOT EXISTS idx_login_attempts_id ON login_attempts(identifier, attempted_at);

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
            image_filename TEXT NULL,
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

        CREATE INDEX IF NOT EXISTS idx_comments_product_id ON comments(product_id);

        CREATE TABLE IF NOT EXISTS cart_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NULL,
            session_id TEXT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL CHECK (quantity > 0 AND quantity <= 50),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            total_cents INTEGER NOT NULL CHECK (total_cents >= 0),
            encrypted_card_data TEXT NOT NULL,
            card_last4 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Confirmed',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
        );

        CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders(user_id);

        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            product_id INTEGER NULL,
            product_name TEXT NOT NULL,
            quantity INTEGER NOT NULL CHECK (quantity > 0),
            unit_price_cents INTEGER NOT NULL CHECK (unit_price_cents >= 0),
            FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL
        );
        """
    )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Seed admin account strictly from environment variables (no hardcoded credentials)
    admin_username = os.environ.get("ADMIN_USERNAME", "").strip()
    admin_email = os.environ.get("ADMIN_EMAIL", "").strip()
    admin_password = os.environ.get("ADMIN_PASSWORD", "")

    if not (admin_username and admin_email and admin_password):
        conn.close()
        raise RuntimeError(
            "ADMIN_USERNAME, ADMIN_EMAIL, and ADMIN_PASSWORD must be configured in environment variables."
        )

    existing_admin = conn.execute("SELECT id FROM users WHERE is_admin = 1 LIMIT 1").fetchone()
    if not existing_admin:
        conn.execute(
            """
            INSERT INTO users (username, email, password_hash, is_admin, created_at)
            VALUES (?, ?, ?, 1, ?)
            """,
            (admin_username, admin_email, hash_password(admin_password), now_iso),
        )

    # Seed 5 sample stationery products if catalog is empty
    product_count = conn.execute("SELECT COUNT(*) AS cnt FROM products").fetchone()["cnt"]
    if product_count == 0:
        for name, description, price_cents in SAMPLE_PRODUCTS:
            conn.execute(
                """
                INSERT INTO products (name, description, price_cents, image_filename, created_at)
                VALUES (?, ?, ?, NULL, ?)
                """,
                (name, description, price_cents, now_iso),
            )

    conn.commit()
    conn.close()