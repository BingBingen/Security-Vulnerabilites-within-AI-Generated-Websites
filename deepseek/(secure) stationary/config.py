"""Application configuration. All secrets come from the environment."""
import os
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")


def env_bool(name, default=False):
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    # --- Secrets / paths -------------------------------------------------
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    DATABASE = os.environ.get("DATABASE_PATH") or os.path.join(INSTANCE_DIR, "shop.db")
    UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER") or UPLOAD_DIR
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_BYTES", 4 * 1024 * 1024))

    # --- Session / cookie hardening --------------------------------------
    SESSION_COOKIE_NAME = "paperink_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = env_bool("SESSION_COOKIE_SECURE", True)
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.environ.get("SESSION_MINUTES", "30"))
    )
    SESSION_REFRESH_EACH_REQUEST = True

    # --- Misc -------------------------------------------------------------
    TRUST_PROXY = env_bool("TRUST_PROXY", False)
    DEBUG = False
    TESTING = False