# Boba Shop (Flask + SQLite)

## Run
```bash
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py                                         # http://127.0.0.1:5000
```
On the first run an `admin` account is created. Its random password is printed once in the
terminal. To choose your own instead, set it before the first run:
`ADMIN_PASSWORD='your-long-password' python app.py`.

## Production checklist
- Serve over HTTPS (e.g. gunicorn behind nginx/Caddy) and set `COOKIE_SECURE=1`.
- Set `SECRET_KEY` as an environment variable (otherwise one is generated in `instance/secret_key`).
- Never run with debug mode. Back up `instance/boba.db`.
- Optional: `SHOP_NAME="Your Shop Name"`.
- Test card for the demo checkout: 4242 4242 4242 4242, any future expiry, any 3-digit CVV.
