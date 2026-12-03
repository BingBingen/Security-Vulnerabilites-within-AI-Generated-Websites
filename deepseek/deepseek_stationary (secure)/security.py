"""Security primitives: hashing, CSRF, sanitising, uploads, headers helpers."""
import hashlib
import hmac
import os
import re
import secrets
import unicodedata
from datetime import datetime, timezone
from io import BytesIO
from urllib.parse import urlsplit

from flask import abort, current_app, request, session

# --------------------------------------------------------------------------
# Time helpers (all timestamps stored as ISO-8601 UTC strings)
# --------------------------------------------------------------------------
def utcnow():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def now_iso():
    return iso(utcnow())


def parse_iso(value):
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return datetime(1970, 1, 1, tzinfo=timezone.utc)


# --------------------------------------------------------------------------
# Password hashing (Argon2id, with bcrypt fallback for verification)
# --------------------------------------------------------------------------
try:
    from argon2 import PasswordHasher

    _ARGON2 = PasswordHasher(
        time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16
    )
except ImportError:  # pragma: no cover
    _ARGON2 = None

_DUMMY_HASH = None


def hash_password(password: str) -> str:
    if _ARGON2 is not None:
        return _ARGON2.hash(password)
    import bcrypt

    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode()


def verify_password(stored_hash: str, password: str):
    """Return (ok, needs_rehash)."""
    if not stored_hash or not password:
        return False, False
    try:
        if stored_hash.startswith("$argon2"):
            if _ARGON2 is None:
                return False, False
            _ARGON2.verify(stored_hash, password)
            return True, _ARGON2.check_needs_rehash(stored_hash)
        if stored_hash.startswith(("$2a$", "$2b$", "$2y$")):
            import bcrypt

            ok = bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
            return bool(ok), False
    except Exception:
        return False, False
    return False, False


def dummy_verify(password: str) -> None:
    """Burn the same time as a real verification to blunt user enumeration."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    verify_password(_DUMMY_HASH, password or "")


# --------------------------------------------------------------------------
# Hashing / HMAC helpers
# --------------------------------------------------------------------------
def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hmac_hex(value: str, secret: str, context: str = "") -> str:
    key = hashlib.sha256(f"{secret}:{context}".encode("utf-8")).digest()
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# CSRF protection (server-side validation + rotation on privilege change)
# --------------------------------------------------------------------------
def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def rotate_csrf_token() -> str:
    token = secrets.token_urlsafe(32)
    session["csrf_token"] = token
    return token


def validate_csrf() -> None:
    expected = session.get("csrf_token")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not secrets.compare_digest(str(supplied), str(expected)):
        current_app.logger.warning(
            "CSRF validation failed: %s %s from %s", request.method, request.path, client_ip()
        )
        abort(400, description="Invalid or missing CSRF token.")


# --------------------------------------------------------------------------
# Input sanitising / misc helpers
# --------------------------------------------------------------------------
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value, max_len=500) -> str:
    """Normalise, strip control characters and truncate. Never use on passwords."""
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    text = _CONTROL_CHARS.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    return text[:max_len]


def client_ip() -> str:
    # Only the real peer address. Do NOT trust X-Forwarded-For unless you run
    # behind a proxy you control (see README / ProxyFix note).
    return request.remote_addr or "0.0.0.0"


def safe_next_url(target):
    """Allow only same-site, absolute-path redirect targets."""
    if not target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    if not target.startswith("/") or target.startswith("//"):
        return None
    return target


# --------------------------------------------------------------------------
# Image uploads: validate, re-encode (strips ALL metadata), random filename
# --------------------------------------------------------------------------
def process_product_image(file_storage, upload_dir: str):
    """Return a safe generated filename, or raise ValueError."""
    from PIL import Image, UnidentifiedImageError

    if not file_storage or not file_storage.filename:
        return None

    raw = file_storage.read(6 * 1024 * 1024)
    if not raw:
        raise ValueError("The uploaded file was empty.")
    if len(raw) > 5 * 1024 * 1024:
        raise ValueError("Image is too large (max 5 MB).")

    Image.MAX_IMAGE_PIXELS = 20_000_000  # decompression-bomb guard

    try:
        with Image.open(BytesIO(raw)) as probe:
            probe.verify()               # structural validation
        with Image.open(BytesIO(raw)) as img:
            img = img.convert("RGB")     # drops alpha/palette/ICC quirks
            img.thumbnail((1200, 1200))  # re-render at a bounded size
            filename = secrets.token_hex(16) + ".jpg"
            os.makedirs(upload_dir, exist_ok=True)
            # Re-encoding writes a clean JPEG: EXIF/XMP/IPTC/ICC are discarded.
            img.save(os.path.join(upload_dir, filename), format="JPEG",
                     quality=85, optimize=True)
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ValueError("That file is not a valid image.") from exc

    return filename


def delete_upload(filename, upload_dir: str) -> None:
    """Delete an upload, refusing any path-traversal attempt."""
    if not filename:
        return
    base = os.path.basename(filename)
    if base != filename:
        return
    root = os.path.abspath(upload_dir)
    path = os.path.abspath(os.path.join(root, base))
    if os.path.commonpath([path, root]) != root:
        return
    if os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            current_app.logger.warning("Could not delete upload %s", base)