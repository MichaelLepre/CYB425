import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)


def _bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _database_uri() -> str:
    raw = os.getenv("DATABASE_URL", "").strip()
    if not raw:
        raw = "sqlite:///" + (INSTANCE_DIR / "scans.db").as_posix()
    if raw.startswith("sqlite:///"):
        rest = raw[len("sqlite:///"):]
        if rest == ":memory:" or rest.startswith("file:"):
            return raw
        path = Path(rest)
        if not path.is_absolute():
            path = BASE_DIR / rest
        path.parent.mkdir(parents=True, exist_ok=True)
        return "sqlite:///" + path.resolve().as_posix()
    return raw


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", "false")
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
    MAX_EMAIL_CHARS = 1_000_000

    AUTH_MODE = os.getenv("AUTH_MODE", "ldap").strip().lower()
    DEV_USERNAME = os.getenv("DEV_USERNAME", "analyst")
    DEV_PASSWORD = os.getenv("DEV_PASSWORD", "changeme")

    LDAP_HOST = os.getenv("LDAP_HOST", "dc01.corp.example.com")
    LDAP_PORT = int(os.getenv("LDAP_PORT", "636"))
    LDAP_USE_SSL = _bool("LDAP_USE_SSL", "true")
    LDAP_START_TLS = _bool("LDAP_START_TLS", "false")
    LDAP_VALIDATE_CERT = _bool("LDAP_VALIDATE_CERT", "true")
    LDAP_CA_CERT_FILE = os.getenv("LDAP_CA_CERT_FILE", "").strip() or None
    LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "DC=corp,DC=example,DC=com")
    LDAP_UPN_SUFFIX = os.getenv("LDAP_UPN_SUFFIX", "corp.example.com")
    LDAP_DOMAIN = os.getenv("LDAP_DOMAIN", "CORP")
    LDAP_USER_FILTER = os.getenv(
        "LDAP_USER_FILTER",
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))",
    )
    LDAP_REQUIRED_GROUP = os.getenv("LDAP_REQUIRED_GROUP", "").strip()
    LDAP_TIMEOUT = int(os.getenv("LDAP_TIMEOUT", "8"))

    ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "").strip()
    CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-4-20250514")

    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", "5000"))
    DEBUG = _bool("FLASK_DEBUG", "false")
