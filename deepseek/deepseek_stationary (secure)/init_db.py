"""Create the database, seed 5 sample products, and bootstrap the admin user.

Run:  python init_db.py
"""
import os
import secrets
import sqlite3
import sys

from dotenv import load_dotenv

load_dotenv()

import security as sec
from config import Config
from db import SCHEMA

SEED_PRODUCTS = [
    ("A5 Hardback Notebook", "Lay-flat dotted notebook, 160 pages, 120 gsm paper.", 1499),
    ("Fountain Pen - Matte Black", "Fine nib, converter included, smooth ink flow.", 2450),
    ("Gel Pens (Pack of 6)", "0.5 mm quick-dry black gel ink. Great for notes.", 899),
    ("Washi Tape Set", "Twelve decorative rolls, 15 mm wide, easy to tear.", 1125),
    ("Desk Organiser Caddy", "Bamboo caddy with three compartments for pens and clips.", 3200),
]

PLACEHOLDERS = {"", "changeme", "password", "admin", "admin123", "letmein"}


def main():
    os.makedirs(os.path.dirname(Config.DATABASE), exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE)
    try:
        conn.executescript(SCHEMA)
        conn.commit()

        # ---- products -----------------------------------------------------
        count = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
        if count == 0:
            now = sec.now_iso()
            conn.executemany(
                """INSERT INTO products (name, description, price_cents, image_filename, created_at)
                   VALUES (?, ?, ?, NULL, ?)""",
                [(n, d, p, now) for (n, d, p) in SEED_PRODUCTS],
            )
            conn.commit()
            print(f"Seeded {len(SEED_PRODUCTS)} sample products.")
        else:
            print(f"Products already present ({count}); skipping seed.")

        # ---- admin --------------------------------------------------------
        username = os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin"
        email = (os.environ.get("ADMIN_EMAIL", "admin@example.com").strip() or
                 "admin@example.com").lower()
        password = os.environ.get("ADMIN_PASSWORD", "")
        generated = False

        if password.strip().lower() in PLACEHOLDERS:
            password = secrets.token_urlsafe(18)
            generated = True

        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()

        if existing:
            print(f"Admin user '{username}' already exists — left unchanged.")
            print("To reset it, delete that row (or the whole DB) and re-run this script.")
        else:
            conn.execute(
                """INSERT INTO users (username, email, password_hash, is_admin, created_at)
                   VALUES (?, ?, ?, 1, ?)""",
                (username, email, sec.hash_password(password), sec.now_iso()),
            )
            conn.commit()
            print("\n=== ADMIN ACCOUNT CREATED ===")
            print(f"  username: {username}")
            if generated:
                print(f"  password: {password}")
                print("  (auto-generated — copy it now, it is not stored anywhere)")
            else:
                print("  password: (the value you set in ADMIN_PASSWORD)")
            print("=============================\n")

        # ---- housekeeping --------------------------------------------------
        conn.execute(
            "DELETE FROM login_attempts WHERE created_at < ?",
            (sec.iso(sec.utcnow().replace(year=sec.utcnow().year - 1)),),
        )
        conn.execute(
            "DELETE FROM rate_events WHERE created_at < ?",
            (sec.iso(sec.utcnow().replace(year=sec.utcnow().year - 1)),),
        )
        conn.commit()
        print("Database ready at:", Config.DATABASE)
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # pragma: no cover
        print("Setup failed:", exc, file=sys.stderr)
        sys.exit(1)