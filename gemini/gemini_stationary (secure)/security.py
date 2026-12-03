import hmac
import io
import json
import logging
import os
import re
import secrets
import time
import uuid
from functools import wraps
from logging.handlers import RotatingFileHandler

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from flask import abort, g, redirect, request, url_for
from PIL import Image, UnidentifiedImageError

# Prevent decompression bomb attacks
Image.MAX_IMAGE_PIXELS = 25_000_000

# Argon2id password hasher (OWASP recommended parameters)
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

# Pre-computed dummy hash for constant-time login checks when user does not exist
_DUMMY_PASSWORD_HASH = ph.hash("ConstantTimeDummyCheck!2026")

SESSION_IDLE_TIMEOUT_SECONDS = 30 * 60       # 30 minutes idle timeout
SESSION_ABSOLUTE_TIMEOUT_SECONDS = 8 * 3600  # 8 hours absolute lifetime

RATE_LIMIT_WINDOW_SECONDS = 15 * 60          # 15-minute window
RATE_LIMIT_MAX_ATTEMPTS_USER = 5             # Max attempts per username/email
RATE_LIMIT_MAX_ATTEMPTS_IP = 15              # Max attempts per IP address

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
SAFE_FILENAME_RE = re.compile(r"^[a-f0-9]{32}\.(png|jpg|webp)$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def setup_security_logger(log_path: str) -> logging.Logger:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    logger = logging.getLogger("stationery_security")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(log_path, maxBytes=2_000_000, backupCount=5, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def get_fernet() -> Fernet:
    key = os.environ.get("CARD_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("CARD_ENCRYPTION_KEY environment variable is required.")
    return Fernet(key.encode("utf-8"))


# --- Password Hashing & Verification (Argon2id) ---

def hash_password(plain_password: str) -> str:
    return ph.hash(plain_password)


def verify_password(stored_hash: str, plain_password: str) -> tuple[bool, bool]:
    """
    Returns (is_valid, needs_rehash).
    """
    try:
        ph.verify(stored_hash, plain_password)
        return True, ph.check_needs_rehash(stored_hash)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False


def dummy_password_check(plain_password: str) -> None:
    """
    Executes Argon2id verification against a dummy hash to prevent timing-based
    account enumeration when a username/email is not found.
    """
    try:
        ph.verify(_DUMMY_PASSWORD_HASH, plain_password)
    except Exception:
        pass


def validate_password_strength(password: str) -> list[str]:
    errors = []
    if len(password) < 10 or len(password) > 128:
        errors.append("Password must be between 10 and 128 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must include at least one special character.")
    return errors


# --- Payment Card Encryption & Validation ---

def luhn_check(card_digits: str) -> bool:
    if not card_digits.isdigit() or not (13 <= len(card_digits) <= 19):
        return False
    total = 0
    reverse_digits = card_digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def encrypt_payment_details(card_number: str, expiry_date: str, cvv: str) -> tuple[str, str]:
    """
    Encrypts sensitive card details using authenticated symmetric encryption (Fernet).
    Returns (encrypted_token_str, last4_digits).
    """
    digits = re.sub(r"[\s-]", "", card_number)
    payload = json.dumps(
        {
            "card_number": digits,
            "expiry_date": expiry_date.strip(),
            "cvv": cvv.strip(),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    token = get_fernet().encrypt(payload).decode("utf-8")
    return token, digits[-4:]


def decrypt_payment_details(encrypted_token: str) -> dict:
    try:
        raw = get_fernet().decrypt(encrypted_token.encode("utf-8"))
        return json.loads(raw.decode("utf-8"))
    except (InvalidToken, json.JSONDecodeError) as exc:
        raise ValueError("Unable to decrypt payment record.") from exc


# --- Input Sanitization ---

def sanitize_text(value: str | None, max_length: int, allow_newlines: bool = False) -> str:
    if not value:
        return ""
    # Remove null bytes and ASCII control characters (except \n and \t if allowed)
    if allow_newlines:
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    else:
        cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", value)
    return cleaned.strip()[:max_length]


def escape_like_pattern(term: str) -> str:
    """
    Escapes SQL LIKE wildcards so user search strings are matched literally.
    """
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --- Image Upload Sanitization & Metadata Stripping ---

def process_and_sanitize_image(file_storage, upload_folder: str) -> str:
    """
    Validates uploaded image file, strips all EXIF/XMP/ICC/GPS metadata by
    reconstructing raw pixel data into a clean image, and saves with a UUID filename.
    """
    if not file_storage or not file_storage.filename:
        raise ValueError("No image file provided.")

    filename = file_storage.filename
    if "." not in filename:
        raise ValueError("Uploaded file must have a valid extension.")

    ext = filename.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        raise ValueError("Allowed image formats are PNG, JPG, JPEG, and WEBP.")

    raw_bytes = file_storage.read()
    if not raw_bytes:
        raise ValueError("Uploaded image file is empty.")
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise ValueError("Image size must not exceed 5 MB.")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as img_verify:
            img_verify.verify()

        with Image.open(io.BytesIO(raw_bytes)) as img:
            img.load()
            target_format = "JPEG" if ext in {"jpg", "jpeg"} else ext.upper()
            target_ext = "jpg" if target_format == "JPEG" else ext

            # Normalize color mode
            if target_format == "JPEG":
                if img.mode in ("RGBA", "LA", "P"):
                    background = Image.new("RGB", img.size, (255, 255, 255))
                    rgba = img.convert("RGBA")
                    background.paste(rgba, mask=rgba.split()[3])
                    working_img = background
                elif img.mode != "RGB":
                    working_img = img.convert("RGB")
                else:
                    working_img = img
            else:
                if img.mode not in ("RGB", "RGBA"):
                    working_img = img.convert("RGBA")
                else:
                    working_img = img

            # Resize excessively large dimensions while maintaining aspect ratio
            working_img.thumbnail((1400, 1400), Image.Resampling.LANCZOS)

            # Strip ALL metadata (EXIF, GPS, XMP, comments, profiles) by creating a fresh image
            clean_img = Image.new(working_img.mode, working_img.size)
            clean_img.putdata(list(working_img.getdata()))

            os.makedirs(upload_folder, exist_ok=True)
            safe_name = f"{uuid.uuid4().hex}.{target_ext}"
            dest_path = os.path.join(upload_folder, safe_name)

            save_kwargs = {"optimize": True}
            if target_format in {"JPEG", "WEBP"}:
                save_kwargs["quality"] = 85

            clean_img.save(dest_path, format=target_format, **save_kwargs)
            return safe_name

    except (UnidentifiedImageError, OSError, SyntaxError) as exc:
        raise ValueError("The uploaded file is not a valid, uncorrupted image.") from exc


def remove_uploaded_image(filename: str | None, upload_folder: str) -> None:
    if not filename or not SAFE_FILENAME_RE.match(filename):
        return
    base_dir = os.path.realpath(upload_folder)
    target_path = os.path.realpath(os.path.join(base_dir, filename))
    if target_path.startswith(base_dir + os.sep) and os.path.isfile(target_path):
        try:
            os.remove(target_path)
        except OSError:
            pass


# --- Server-Side Sessions & CSRF Protection ---

def get_client_ip() -> str:
    # Rely on direct remote_addr unless behind a trusted reverse proxy
    return (request.remote_addr or "127.0.0.1")[:45]


def create_server_session(db, user_id: int | None = None) -> dict:
    now = int(time.time())
    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expires_at = now + SESSION_ABSOLUTE_TIMEOUT_SECONDS
    db.execute(
        """
        INSERT INTO sessions (session_id, user_id, csrf_token, created_at, last_active_at, expires_at, revoked)
        VALUES (?, ?, ?, ?, ?, ?, 0)
        """,
        (session_id, user_id, csrf_token, now, now, expires_at),
    )
    db.commit()
    return {
        "session_id": session_id,
        "user_id": user_id,
        "csrf_token": csrf_token,
        "created_at": now,
        "last_active_at": now,
        "expires_at": expires_at,
        "revoked": 0,
    }


def load_active_session(db, session_id: str | None) -> dict | None:
    if not session_id or len(session_id) > 128:
        return None
    row = db.execute(
        "SELECT * FROM sessions WHERE session_id = ? AND revoked = 0",
        (session_id,),
    ).fetchone()
    if not row:
        return None

    now = int(time.time())
    if now > row["expires_at"] or (now - row["last_active_at"]) > SESSION_IDLE_TIMEOUT_SECONDS:
        revoke_session(db, session_id)
        return None

    db.execute(
        "UPDATE sessions SET last_active_at = ? WHERE session_id = ?",
        (now, session_id),
    )
    db.commit()
    return dict(row)


def revoke_session(db, session_id: str | None) -> None:
    if not session_id:
        return
    db.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
    db.commit()


def revoke_all_user_sessions(db, user_id: int, except_session_id: str | None = None) -> None:
    if except_session_id:
        db.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND session_id != ?",
            (user_id, except_session_id),
        )
    else:
        db.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
    db.commit()


def regenerate_session(db, old_session_id: str | None, user_id: int | None) -> dict:
    """
    Revokes the prior session and issues a fresh session_id and csrf_token
    to prevent session fixation and hijacking.
    """
    new_session = create_server_session(db, user_id=user_id)
    if old_session_id:
        # Migrate any guest cart items tied to the old session
        if user_id is not None:
            migrate_guest_cart_to_user(db, old_session_id, user_id)
        else:
            db.execute(
                "UPDATE cart_items SET session_id = ? WHERE session_id = ? AND user_id IS NULL",
                (new_session["session_id"], old_session_id),
            )
            db.commit()
        revoke_session(db, old_session_id)
    return new_session


def rotate_csrf_token(db, session_id: str) -> str:
    new_token = secrets.token_urlsafe(32)
    db.execute(
        "UPDATE sessions SET csrf_token = ? WHERE session_id = ? AND revoked = 0",
        (new_token, session_id),
    )
    db.commit()
    return new_token


def verify_csrf_token(submitted_token: str | None) -> bool:
    if not g.get("session_data") or not submitted_token:
        return False
    expected = g.session_data.get("csrf_token", "")
    return hmac.compare_digest(expected, submitted_token)


def migrate_guest_cart_to_user(db, guest_session_id: str, user_id: int) -> None:
    guest_rows = db.execute(
        "SELECT product_id, quantity FROM cart_items WHERE session_id = ? AND user_id IS NULL",
        (guest_session_id,),
    ).fetchall()
    for row in guest_rows:
        existing = db.execute(
            "SELECT id, quantity FROM cart_items WHERE user_id = ? AND product_id = ?",
            (user_id, row["product_id"]),
        ).fetchone()
        if existing:
            new_qty = min(existing["quantity"] + row["quantity"], 50)
            db.execute("UPDATE cart_items SET quantity = ? WHERE id = ?", (new_qty, existing["id"]))
        else:
            db.execute(
                "INSERT INTO cart_items (user_id, session_id, product_id, quantity) VALUES (?, NULL, ?, ?)",
                (user_id, row["product_id"], min(row["quantity"], 50)),
            )
    db.execute("DELETE FROM cart_items WHERE session_id = ? AND user_id IS NULL", (guest_session_id,))
    db.commit()


# --- Rate Limiting & Failed Login Logging (Never logs passwords) ---

def is_login_rate_limited(db, ip_address: str, identifier: str) -> tuple[bool, int]:
    cutoff = int(time.time()) - RATE_LIMIT_WINDOW_SECONDS
    norm_id = identifier.lower().strip()[:120]

    ip_row = db.execute(
        "SELECT COUNT(*) AS cnt, MIN(attempted_at) AS oldest FROM login_attempts WHERE ip_address = ? AND attempted_at >= ?",
        (ip_address, cutoff),
    ).fetchone()

    user_row = db.execute(
        "SELECT COUNT(*) AS cnt, MIN(attempted_at) AS oldest FROM login_attempts WHERE identifier = ? AND attempted_at >= ?",
        (norm_id, cutoff),
    ).fetchone()

    now = int(time.time())
    if user_row and user_row["cnt"] >= RATE_LIMIT_MAX_ATTEMPTS_USER:
        retry_after = max(1, (user_row["oldest"] + RATE_LIMIT_WINDOW_SECONDS) - now)
        return True, retry_after
    if ip_row and ip_row["cnt"] >= RATE_LIMIT_MAX_ATTEMPTS_IP:
        retry_after = max(1, (ip_row["oldest"] + RATE_LIMIT_WINDOW_SECONDS) - now)
        return True, retry_after
    return False, 0


def record_failed_login(db, logger: logging.Logger, ip_address: str, identifier: str, reason: str) -> None:
    """
    Logs failed login metadata without ever recording or inspecting the submitted password.
    """
    now = int(time.time())
    safe_identifier = sanitize_text(identifier.lower(), 120)
    safe_reason = sanitize_text(reason, 80)
    user_agent = sanitize_text(request.headers.get("User-Agent", ""), 200)

    db.execute(
        "INSERT INTO login_attempts (ip_address, identifier, attempted_at, reason) VALUES (?, ?, ?, ?)",
        (ip_address, safe_identifier, now, safe_reason),
    )
    # Clean up expired attempts older than 24 hours
    db.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now - 86400,))
    db.commit()

    logger.warning(
        "FAILED_LOGIN ip=%s identifier=%s reason=%s user_agent=%s",
        ip_address,
        safe_identifier,
        safe_reason,
        user_agent,
    )


def clear_failed_logins(db, ip_address: str, identifier: str) -> None:
    norm_id = sanitize_text(identifier.lower(), 120)
    db.execute(
        "DELETE FROM login_attempts WHERE ip_address = ? AND identifier = ?",
        (ip_address, norm_id),
    )
    db.commit()


# --- Authorization Decorators ---

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("login", next=request.path))
        if not g.user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)

    return wrapped