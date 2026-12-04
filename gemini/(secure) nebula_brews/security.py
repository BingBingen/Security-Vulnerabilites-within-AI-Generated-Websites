import os
import re
import hmac
import time
import uuid
import base64
import secrets
import logging
from functools import wraps
from datetime import datetime, timedelta, timezone
from collections import defaultdict

from flask import session, request, abort, redirect, url_for, flash, g
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet
from PIL import Image

# Configure security audit logger (never logs passwords or card details)
os.makedirs("logs", exist_ok=True)
security_logger = logging.getLogger("security_audit")
security_logger.setLevel(logging.INFO)
file_handler = logging.FileHandler("logs/security.log")
file_handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
security_logger.addHandler(file_handler)

# Argon2id Password Hasher
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)

# In-memory rate limiting tracker: {key: [timestamps]}
FAILED_LOGINS = defaultdict(list)
RATE_LIMIT_WINDOW = 300  # 5 minutes
MAX_LOGIN_ATTEMPTS = 5


def get_cipher() -> Fernet:
    key = os.environ.get("ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("ENCRYPTION_KEY environment variable is missing.")
    return Fernet(key.encode("utf-8"))


def encrypt_sensitive_data(plaintext: str) -> str:
    cipher = get_cipher()
    return cipher.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_sensitive_data(ciphertext: str) -> str:
    cipher = get_cipher()
    return cipher.decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(stored_hash: str, provided_password: str) -> bool:
    try:
        return ph.verify(stored_hash, provided_password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def validate_password_strength(password: str) -> tuple[bool, str]:
    if len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one digit."
    if not re.search(r"[^\w\s]", password):
        return False, "Password must include at least one special character."
    return True, ""


def validate_username(username: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_]{3,30}", username))


def validate_email(email: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)) and len(email) <= 120


def validate_card_luhn(card_number: str) -> bool:
    digits = re.sub(r"\D", "", card_number)
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, digit in enumerate(reverse_digits):
        n = int(digit)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def check_rate_limit(identifier: str) -> bool:
    """Returns True if allowed, False if rate limited."""
    now = time.time()
    attempts = [t for t in FAILED_LOGINS[identifier] if now - t < RATE_LIMIT_WINDOW]
    FAILED_LOGINS[identifier] = attempts
    return len(attempts) < MAX_LOGIN_ATTEMPTS


def record_failed_login(ip_address: str, username: str):
    now = time.time()
    FAILED_LOGINS[ip_address].append(now)
    FAILED_LOGINS[f"user:{username.lower()}"].append(now)
    # Log attempt without password or timing/enumeration hints
    safe_user = re.sub(r"[^A-Za-z0-9_@.-]", "_", username)[:50]
    security_logger.warning(f"Failed login attempt | IP={ip_address} | TargetUser={safe_user}")


def clear_failed_logins(ip_address: str, username: str):
    FAILED_LOGINS.pop(ip_address, None)
    FAILED_LOGINS.pop(f"user:{username.lower()}", None)


def generate_csrf_token() -> str:
    token = secrets.token_urlsafe(32)
    session["_csrf_token"] = token
    return token


def validate_csrf():
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        session_token = session.get("_csrf_token")
        form_token = request.form.get("csrf_token")
        if not session_token or not form_token or not hmac.compare_digest(session_token, form_token):
            security_logger.warning(f"CSRF validation failed | IP={request.remote_addr} | Path={request.path}")
            abort(403, description="Invalid or missing CSRF token.")
        # Regenerate CSRF token after successful validation
        generate_csrf_token()


def rotate_session(user_row=None):
    """Prevents session fixation by clearing old session data and generating fresh identifiers."""
    preserved_cart = session.get("cart", {})
    session.clear()
    session.permanent = True
    session["_session_id"] = secrets.token_urlsafe(32)
    session["_created_at"] = datetime.now(timezone.utc).isoformat()
    generate_csrf_token()
    if user_row:
        session["user_id"] = user_row["id"]
        session["session_version"] = user_row["session_version"]
        session["cart"] = preserved_cart


def sanitize_and_save_image(file_storage, upload_folder: str) -> str:
    """
    Validates image integrity via Pillow, strips all EXIF/metadata by creating
    a clean pixel buffer, and saves with a randomized UUID filename.
    """
    if not file_storage or not file_storage.filename:
        raise ValueError("No file provided.")

    allowed_extensions = {".png", ".jpg", ".jpeg", ".webp"}
    _, ext = os.path.splitext(file_storage.filename.lower())
    if ext not in allowed_extensions:
        raise ValueError("Unsupported file extension. Use PNG, JPG, or WEBP.")

    try:
        img = Image.open(file_storage.stream)
        img.verify()  # Verify file is not corrupted or disguised script
    except Exception:
        raise ValueError("Invalid or corrupted image file.")

    # Re-open after verify() to read pixel data and strip metadata
    file_storage.stream.seek(0)
    with Image.open(file_storage.stream) as clean_src:
        clean_src.load()
        mode = "RGBA" if clean_src.mode in ("RGBA", "LA", "P") else "RGB"
        converted = clean_src.convert(mode)

        # Create brand-new Image object with zero EXIF/info dictionaries
        stripped_img = Image.new(mode, converted.size)
        stripped_img.putdata(list(converted.getdata()))

        # Constrain dimensions to prevent decompression bomb / layout breakage
        stripped_img.thumbnail((1200, 1200))

        safe_filename = f"{uuid.uuid4().hex}.png"
        os.makedirs(upload_folder, exist_ok=True)
        destination = os.path.join(upload_folder, safe_filename)

        # Verify resolved path stays within upload_folder (prevent path traversal)
        if os.path.commonpath([os.path.abspath(upload_folder), os.path.abspath(destination)]) != os.path.abspath(upload_folder):
            raise ValueError("Invalid destination path.")

        stripped_img.save(destination, format="PNG", optimize=True)
        return safe_filename


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if g.user is None:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if g.user is None or not g.user["is_admin"]:
            security_logger.warning(f"Unauthorized admin access attempt | IP={request.remote_addr} | Path={request.path}")
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

