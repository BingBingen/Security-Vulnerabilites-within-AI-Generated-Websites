"""Security helpers: hashing, headers, sanitization, upload validation."""
import os
import re
import secrets
from io import BytesIO
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHash
from PIL import Image
from werkzeug.utils import secure_filename

# Argon2id parameters (defaults are already OWASP-recommended)
ph = PasswordHasher(
    time_cost=3,
    memory_cost=64 * 1024,  # 64 MB
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def hash_password(plain: str) -> str:
    return ph.hash(plain)


def verify_password(stored_hash: str, plain: str) -> bool:
    try:
        return ph.verify(stored_hash, plain)
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def needs_rehash(stored_hash: str) -> bool:
    try:
        return ph.check_needs_rehash(stored_hash)
    except InvalidHash:
        return True


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


# --- Security headers ---
def apply_security_headers(response):
    # Content-Security-Policy: no inline scripts, no eval, self-only assets.
    csp = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    response.headers["Content-Security-Policy"] = csp
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    # Prevent caching of authenticated responses
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


# --- Input sanitization ---
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def sanitize_username(value: str) -> str:
    value = (value or "").strip()
    if not _USERNAME_RE.match(value):
        raise ValueError("Username must be 3-32 chars: letters, digits, _ . -")
    return value


def sanitize_email(value: str) -> str:
    value = (value or "").strip().lower()
    if not _EMAIL_RE.match(value) or len(value) > 254:
        raise ValueError("Invalid email")
    return value


def sanitize_text(value: str, max_len: int = 2000) -> str:
    value = (value or "").strip()
    if len(value) > max_len:
        raise ValueError(f"Text too long (max {max_len})")
    # Remove control chars (keeps normal newlines/tabs)
    value = "".join(ch for ch in value if ch == "\n" or ch == "\t" or 32 <= ord(ch) < 127 or ord(ch) > 127)
    return value


# --- Upload sanitization ---
def allowed_extension(filename: str) -> bool:
    from config import Config
    return "." in filename and filename.rsplit(".", 1)[1].lower() in Config.ALLOWED_IMAGE_EXTENSIONS


def safe_save_image(file_storage, upload_folder: str) -> str:
    """
    Validate image, strip metadata by re-encoding, save to random filename.
    Returns the relative filename. Raises ValueError on invalid input.
    """
    original = secure_filename(file_storage.filename or "")
    if not original or not allowed_extension(original):
        raise ValueError("Invalid file type")

    data = file_storage.read()
    if not data or len(data) > 2 * 1024 * 1024:
        raise ValueError("File too large or empty")

    try:
        img = Image.open(BytesIO(data))
        img.verify()  # verify integrity
    except Exception as exc:
        raise ValueError("Not a valid image") from exc

    # Re-open and re-encode to strip all metadata (EXIF, ICC, comments, XMP)
    img = Image.open(BytesIO(data))
    img_format = img.format or "PNG"
    # Force RGB for JPEG, keep alpha for PNG/WebP
    if img_format.upper() in ("JPG", "JPEG"):
        img = img.convert("RGB")
        ext = ".jpg"
    elif img_format.upper() == "PNG":
        ext = ".png"
    elif img_format.upper() == "WEBP":
        ext = ".webp"
    elif img_format.upper() == "GIF":
        ext = ".gif"
    else:
        ext = ".png"

    # Resize huge images
    if img.width > 2000 or img.height > 2000:
        img.thumbnail((2000, 2000))

    # Write to in-memory buffer, then to disk under random name
    out = BytesIO()
    save_format = "JPEG" if ext == ".jpg" else ext.upper().lstrip(".")
    if save_format == "GIF":
        save_format = "PNG"
        ext = ".png"
    img.save(out, format=save_format, optimize=True)
    out.seek(0)

    filename = f"{secrets.token_hex(16)}{ext}"
    os.makedirs(upload_folder, exist_ok=True)
    # Prevent path traversal: destination is upload_folder + a random name
    destination = os.path.join(upload_folder, filename)
    with open(destination, "wb") as f:
        f.write(out.read())
    return filename
