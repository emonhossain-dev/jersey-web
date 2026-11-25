"""All settings come from environment variables (or a .env file)."""
import os
import secrets
import logging

from dotenv import load_dotenv

load_dotenv()
log = logging.getLogger("jersey")


def _bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None or v == "" else v.strip().lower() in ("1", "true", "yes", "on")


def _db_url(url: str) -> str:
    # accept the usual postgres:// and postgresql:// forms (driver: psycopg 3)
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


class Settings:
    def __init__(self) -> None:
        env = os.environ.get
        self.app_name = env("APP_NAME", "Jersey Auto")
        self.base_url = env("BASE_URL", "http://localhost:8000").rstrip("/")
        self.database_url = _db_url(env("DATABASE_URL", "sqlite:///./jersey.db"))
        key = env("SECRET_KEY", "")
        if not key:
            key = secrets.token_urlsafe(48)
            log.warning("SECRET_KEY is not set: a temporary key is used, every login is lost on restart. Set SECRET_KEY in .env")
        self.secret_key = key
        self.admin_email = env("ADMIN_EMAIL", "").strip().lower()
        self.admin_password = env("ADMIN_PASSWORD", "")
        self.admin_name = env("ADMIN_NAME", "Admin")
        self.cookie_secure = _bool("COOKIE_SECURE", False)
        self.trust_proxy = _bool("TRUST_PROXY", False)
        self.require_email_verification = _bool("REQUIRE_EMAIL_VERIFICATION", False)
        self.smtp_host = env("SMTP_HOST", "")
        self.smtp_port = int(env("SMTP_PORT", "587") or 587)
        self.smtp_user = env("SMTP_USER", "")
        self.smtp_password = env("SMTP_PASSWORD", "")
        self.smtp_from = env("SMTP_FROM", "Jersey Auto <no-reply@localhost>")
        self.smtp_ssl = _bool("SMTP_SSL", False)
        self.support_contact = env("SUPPORT_CONTACT", "")
        self.download_url = env("DOWNLOAD_URL", "")
        self.access_ttl_min = int(env("ACCESS_TTL_MIN", "60") or 60)
        self.refresh_ttl_days = int(env("REFRESH_TTL_DAYS", "30") or 30)
        self.session_hours = 24
        self.remember_days = 30


settings = Settings()
