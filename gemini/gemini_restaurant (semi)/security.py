import os
import re
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urljoin, urlparse

from flask import abort, flash, g, redirect, request, url_for
from PIL import Image, UnidentifiedImageError

ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_.-]{3,30}$")
EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


class LoginRateLimiter:
    """In-memory sliding-window brute-force limiter (OWASP A07)."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 900):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, list[float]] = defaultdict(list)

    def _prune(self, key: str) -> None:
        cutoff = time.time() - self.window_seconds
        self._attempts[key] = [ts for ts in self._attempts[key] if ts > cutoff]

    def is_blocked(self, key: str) -> bool:
        self._prune(key)
        return len(self._attempts[key]) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        self._prune(key)
        self._attempts[key].append(time.time())

    def reset(self, key: str) -> None:
        self._attempts.pop(key, None)


login_limiter = LoginRateLimiter()


def is_safe_redirect_url(target: str | None) -> bool:
    """Prevent open-redirect vulnerabilities (OWASP A01)."""
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


def validate_username(username: str) -> tuple[bool, str]:
    if not username or not USERNAME_REGEX.match(username):
        return (
            False,
            "Username must be 3–30 characters using letters, numbers, underscores, dots, or hyphens.",
        )
    return True, ""


def validate_email(email: str) -> tuple[bool, str]:
    if not email or len(email) > 120 or not EMAIL_REGEX.match(email):
        return False, "Please enter a valid email address."
    return True, ""


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce strong password policy (OWASP A07)."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    return True, ""


def _luhn_check(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _detect_card_brand(digits: str) -> str:
    if digits.startswith("4"):
        return "Visa"
    if digits[:2] in {"51", "52", "53", "54", "55"} or (
        2221 <= int(digits[:4]) <= 2720
    ):
        return "Mastercard"
    if digits[:2] in {"34", "37"}:
        return "American Express"
    if digits.startswith("6011") or digits.startswith("65"):
        return "Discover"
    return "Card"


def validate_and_mask_card(
    cardholder_name: str, card_number: str, expiry: str, cvv: str
) -> tuple[bool, str, dict[str, str]]:
    """
    Validate cardholder, Luhn checksum, expiry date, and CVV format.
    Returns masked last-4 metadata only; full PAN and CVV are discarded
    immediately to prevent sensitive data exposure (OWASP A02 / PCI-DSS).
    """
    name = cardholder_name.strip()
    if len(name) < 2 or len(name) > 100:
        return False, "Please enter the cardholder's full name.", {}

    digits = re.sub(r"[\s-]", "", card_number)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False, "Card number must contain 13 to 19 digits.", {}

    if not _luhn_check(digits):
        return False, "Invalid card number checksum. Please check the digits.", {}

    expiry_clean = expiry.strip()
    match = re.match(r"^(0[1-9]|1[0-2])/(\d{2}|\d{4})$", expiry_clean)
    if not match:
        return False, "Expiry date must be in MM/YY format.", {}

    exp_month = int(match.group(1))
    exp_year_raw = match.group(2)
    exp_year = int(exp_year_raw) + 2000 if len(exp_year_raw) == 2 else int(exp_year_raw)

    now = datetime.now(timezone.utc)
    if (exp_year, exp_month) < (now.year, now.month):
        return False, "This payment card is expired.", {}

    cvv_clean = cvv.strip()
    if not cvv_clean.isdigit() or len(cvv_clean) not in (3, 4):
        return False, "CVV must be 3 or 4 digits.", {}

    brand = _detect_card_brand(digits)
    last4 = digits[-4:]
    formatted_expiry = f"{exp_month:02d}/{str(exp_year)[-2:]}"

    return (
        True,
        "",
        {
            "cardholder_name": name,
            "card_brand": brand,
            "card_last4": last4,
            "card_expiry": formatted_expiry,
        },
    )


def save_product_image(file_storage, upload_folder: str) -> tuple[bool, str]:
    """
    Safely validate and store an uploaded image file (OWASP A01 / A04):
    - Enforce extension allowlist
    - Verify binary image integrity using Pillow
    - Assign a random UUID filename to eliminate path traversal
    """
    if not file_storage or not file_storage.filename:
        return False, "No image file selected."

    _, ext = os.path.splitext(file_storage.filename.lower())
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        return False, "Allowed image formats: PNG, JPG, JPEG, WEBP."

    try:
        file_storage.stream.seek(0)
        with Image.open(file_storage.stream) as img:
            img.verify()
    except (UnidentifiedImageError, OSError, ValueError):
        return False, "Uploaded file is not a valid image."

    file_storage.stream.seek(0)
    safe_name = f"{uuid.uuid4().hex}{ext}"
    destination = os.path.join(upload_folder, safe_name)
    file_storage.save(destination)
    return True, safe_name


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped_view


def admin_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash("Please log in with an administrator account.", "warning")
            return redirect(url_for("login", next=request.path))
        if not g.user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view