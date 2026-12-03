"""Initialize the private instance and create a random local admin credential."""
import argparse
import json
import os
from pathlib import Path
import secrets
from cryptography.fernet import Fernet


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--instance', default=str(Path(__file__).resolve().parent / 'instance'))
    args = parser.parse_args()
    os.umask(0o077)
    path = Path(args.instance).resolve()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = path / 'secrets.json'
    if not config.exists():
        if (path / 'shop.sqlite3').exists():
            raise SystemExit('Database exists without keys. Restore keys from backup.')
        with config.open('x', encoding='utf-8') as handle:
            json.dump({'secret_key': secrets.token_hex(32), 'lookup_key': secrets.token_hex(32),
                       'encryption_key': Fernet.generate_key().decode('ascii')}, handle)
    from app import create_app, db, password_hasher, email_fields
    app = create_app(path)
    with app.app_context():
        conn = db()
        conn.executescript((Path(__file__).resolve().parent / 'schema.sql').read_text())
        with conn:
            if not conn.execute('SELECT 1 FROM products LIMIT 1').fetchone():
                conn.executemany('INSERT INTO products(name,description,price_cents) VALUES(?,?,?)', [
                    ('A5 Hardcover Notebook','160 lined pages with a durable linen-style cover.',1299),
                    ('Black Gel Pen Set','Six smooth-writing 0.5 mm black gel pens.',649),
                    ('Pastel Highlighter Set','Five gentle pastel colors for notes and study.',899),
                    ('Weekly Desk Planner','Undated 52-week planner for your desk.',1499),
                    ('Sticky Note Collection','Assorted repositionable notes and page markers.',499)])
            if conn.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
                print('Admin already exists. Existing credentials unchanged.')
                return
            username = 'owner_' + secrets.token_hex(4)
            password = secrets.token_urlsafe(24)
            encrypted, lookup = email_fields(username + '@example.invalid')
            conn.execute('INSERT INTO users(username,email_cipher,email_lookup,password_hash,role) VALUES(?,?,?,?,?)',
                         (username,encrypted,lookup,password_hasher.hash(password),'admin'))
        print('Admin username:', username)
        print('Admin password:', password)
        print('Save these privately; the password is not recoverable from the database.')

if __name__ == '__main__':
    main()
