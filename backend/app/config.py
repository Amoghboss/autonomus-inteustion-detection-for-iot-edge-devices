from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
VERSION = "0.1.0"


def _load_dotenv(path: Path) -> None:
    """Minimal .env reader: KEY=VALUE lines, existing environment wins."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    env: str
    database_path: Path
    secret_key: str
    cookie_secure: bool
    allowed_origins: tuple[str, ...] = ()
    trust_proxy: bool = False
    frontend_dist: Path | None = None

    session_cookie: str = "sentinel_session"
    csrf_cookie: str = "sentinel_csrf"

    # Session lifetimes in seconds: (absolute, idle)
    session_default: tuple[int, int] = (12 * 3600, 2 * 3600)
    session_remember: tuple[int, int] = (30 * 86400, 7 * 86400)

    @property
    def is_production(self) -> bool:
        return self.env == "production"


def load_settings(strict: bool = True) -> Settings:
    """Build settings from the environment.

    strict=False is for the admin CLI, which only needs the database path and
    must not demand a signing secret.
    """
    _load_dotenv(BASE_DIR / ".env")

    env = "production" if os.environ.get("VERCEL") == "1" else os.environ.get("SENTINEL_ENV", "development").strip().lower()
    secret = os.environ.get("SENTINEL_SECRET_KEY", "").strip()
    if env == "production" and strict and len(secret) < 32:
        raise RuntimeError(
            "SENTINEL_SECRET_KEY must be set to at least 32 characters when SENTINEL_ENV=production."
        )
    if not secret:
        # Development only: a per-process key. CSRF tokens simply get re-issued after a restart.
        secret = secrets.token_urlsafe(48)

    db_path = Path(os.environ.get("SENTINEL_DATABASE_PATH", BASE_DIR / "data" / "sentinel.db"))
    if not db_path.is_absolute():
        db_path = (BASE_DIR / db_path).resolve()

    dev_origins = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    )
    extra = tuple(o.strip().rstrip("/") for o in os.environ.get("SENTINEL_ALLOWED_ORIGINS", "").split(",") if o.strip())
    origins = extra + (dev_origins if env != "production" else ())

    dist_env = os.environ.get("SENTINEL_FRONTEND_DIST")
    dist = Path(dist_env) if dist_env else BASE_DIR.parent / "frontend" / "dist"

    return Settings(
        env=env,
        database_path=db_path,
        secret_key=secret,
        cookie_secure=env == "production" or _flag("SENTINEL_COOKIE_SECURE", False),
        allowed_origins=origins,
        trust_proxy=_flag("SENTINEL_TRUST_PROXY", os.environ.get("VERCEL") == "1"),
        frontend_dist=dist if dist.is_dir() else None,
    )
