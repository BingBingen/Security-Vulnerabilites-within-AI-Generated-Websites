import os, secrets, sqlite3
from pathlib import Path
from argon2 import PasswordHasher
os.umask(0o077)
root=Path(__file__).resolve().parent
folder=root/'instance'; folder.mkdir(exist_ok=True)
ph=PasswordHasher()
for name,value in [('secret',secrets.token_hex(32)),('dummy',ph.hash(secrets.token_urlsafe(32)))]:
    try:
        with (folder/name).open('x') as f: f.write(value)
    except FileExistsError: pass
with sqlite3.connect(folder/'shop.sqlite3') as c:
    c.executescript((root/'schema.sql').read_text())
    if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        password=secrets.token_urlsafe(24)
        c.execute("INSERT INTO users(username,email,password,role) VALUES (?,?,?,'admin')",('admin','admin@example.invalid',ph.hash(password)))
        print('Admin username: admin\nAdmin password:',password)
    if not c.execute('SELECT 1 FROM products').fetchone():
        c.executemany('INSERT INTO products(name,description,price) VALUES (?,?,?)',[('Summit 30','Weather-resistant hiking pack',8900),('Metro 18','Compact commuter backpack',5900),('Campus Classic','Everyday school backpack',4500),('Expedition 55','Large multi-day trekking pack',14900),('Weekender 25','Versatile travel backpack',7900)])
print('Setup complete.')
