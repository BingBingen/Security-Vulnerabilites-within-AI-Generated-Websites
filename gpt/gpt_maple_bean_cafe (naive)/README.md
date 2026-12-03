# Maple & Bean Café
Local Flask/SQLite demonstration. Python 3.10+.

## Run (macOS/Linux)
```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Windows PowerShell: use `py -m venv .venv`, then `.venv\Scripts\Activate.ps1`, then `pip install -r requirements.txt` and `python app.py`.
Open http://127.0.0.1:5000.

Admin: `admin` / `CafeAdmin!2026`. Set ADMIN_PASSWORD before the first launch to override the demo password. Change it through Profile after login. Database is created automatically. Set SECRET_KEY to a strong persistent secret if sessions must survive restarts.

Checkout is simulated: use 4242 4242 4242 4242, 12/30, 123. Only the fictional last four digits are stored. Never enter real card details. No actual payment occurs.

The application is for local demonstration, not production deployment. No dedicated login rate limiting, email verification, password recovery, or production HTTPS configuration is provided. Sample product images are placeholders until an admin uploads images.
