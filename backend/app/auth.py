from __future__ import annotations

import hashlib
import logging
import sqlite3
import time
from dataclasses import dataclass
from typing import Iterator
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from . import db, ratelimit, security
from .config import Settings
from .errors import ApiError

log = logging.getLogger("sentinel.auth")

router = APIRouter(prefix="/api/auth", tags=["auth"])
me_router = APIRouter(prefix="/api", tags=["session"])

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
GENERIC_LOGIN_ERROR = "Invalid username or password."


# --- Dependencies ---------------------------------------------------------------------

def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_conn(request: Request) -> Iterator[sqlite3.Connection]:
    conn = db.connect(request.app.state.settings.database_path)
    try:
        yield conn
    finally:
        conn.close()


@dataclass
class AuthContext:
    user: dict
    token_hash: str
    expires_at: int


def _public_user(row: sqlite3.Row) -> dict:
    return {"id": row["uid"], "username": row["username"], "email": row["email"], "role": row["role"]}


def load_session(request: Request, conn: sqlite3.Connection, settings: Settings) -> AuthContext | None:
    token = request.cookies.get(settings.session_cookie)
    if not token or len(token) > 128:
        return None
    now = int(time.time())
    token_hash = security.hash_token(token)
    row = conn.execute(
        """SELECT s.last_seen_at, s.expires_at, s.idle_timeout,
                  u.id AS uid, u.username, u.email, u.role, u.is_active
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?""",
        (token_hash,),
    ).fetchone()
    if row is None:
        return None
    expired = row["expires_at"] <= now or row["last_seen_at"] + row["idle_timeout"] <= now
    if expired or not row["is_active"]:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        return None
    if now - row["last_seen_at"] >= 60:  # sliding idle window, written at most once a minute
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (now, token_hash))
    return AuthContext(user=_public_user(row), token_hash=token_hash, expires_at=row["expires_at"])


def require_user(
    request: Request,
    conn: sqlite3.Connection = Depends(get_conn),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    ctx = load_session(request, conn, settings)
    if ctx is None:
        raise ApiError(401, "not_authenticated", "Sign in to continue.")
    return ctx


def csrf_protect(request: Request, settings: Settings = Depends(get_settings)) -> None:
    """Origin check plus signed double-submit token on every state-changing request."""
    if request.method in SAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if origin is not None:
        same_host = urlparse(origin).netloc == request.headers.get("host", "")
        if origin.rstrip("/") not in settings.allowed_origins and not same_host:
            raise ApiError(403, "origin_not_allowed", "This request came from an untrusted origin.")
    if not security.csrf_valid(
        settings.secret_key,
        request.headers.get("x-csrf-token"),
        request.cookies.get(settings.csrf_cookie),
    ):
        raise ApiError(403, "csrf_invalid", "Your session check expired. Refresh and try again.")


# --- Helpers --------------------------------------------------------------------------

def client_ip(request: Request, settings: Settings) -> str:
    if settings.trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[-1].strip()  # entry appended by our own proxy
    return request.client.host if request.client else "unknown"


def _cookie_args(settings: Settings) -> dict:
    return {"httponly": True, "secure": settings.cookie_secure, "samesite": "strict", "path": "/"}


def _set_csrf_cookie(response: Response, settings: Settings) -> str:
    token = security.new_csrf_token(settings.secret_key)
    response.set_cookie(settings.csrf_cookie, token, **_cookie_args(settings))
    return token


def _short(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:8]


# --- Schemas --------------------------------------------------------------------------

class LoginIn(BaseModel):
    identifier: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=security.MAX_PASSWORD_LENGTH)
    remember: bool = False


# --- Routes ---------------------------------------------------------------------------

@router.get("/csrf")
def issue_csrf(response: Response, settings: Settings = Depends(get_settings)) -> dict:
    return {"csrfToken": _set_csrf_cookie(response, settings)}


@router.post("/login", dependencies=[Depends(csrf_protect)])
def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_conn),
    settings: Settings = Depends(get_settings),
) -> dict:
    identifier = payload.identifier.strip().lower()
    if not identifier:
        raise ApiError(400, "invalid_request", "Enter your username or email.")
    ip = client_ip(request, settings)

    wait = ratelimit.blocked_for(conn, ip, identifier)
    if wait:
        mins = ratelimit.minutes(wait)
        log.warning("login_throttled ip=%s ident=%s", ip, _short(identifier))
        raise ApiError(
            429,
            "rate_limited",
            f"Too many sign-in attempts. Try again in {mins} minute{'s' if mins != 1 else ''}.",
            headers={"Retry-After": str(wait)},
        )

    user = conn.execute(
        "SELECT * FROM users WHERE username = ? OR email = ?", (identifier, identifier)
    ).fetchone()
    # Always run one Argon2 verification so timing does not reveal whether the account exists.
    password_ok = security.verify_password(user["password_hash"] if user else security.DUMMY_HASH, payload.password)

    if user is None or not password_ok or not user["is_active"]:
        ratelimit.record_failure(conn, ip, identifier)
        log.warning("login_failed ip=%s ident=%s", ip, _short(identifier))
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)

    if security.needs_rehash(user["password_hash"]):
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (security.hash_password(payload.password), user["id"]))

    ratelimit.clear(conn, ip, identifier)

    # New token on every sign-in (prevents fixation); drop any session this browser already held.
    stale = request.cookies.get(settings.session_cookie)
    if stale:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (security.hash_token(stale),))
    now = int(time.time())
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    lifetime, idle = settings.session_remember if payload.remember else settings.session_default
    token = security.new_session_token()
    conn.execute(
        """INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at, idle_timeout, remember, ip, user_agent)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            security.hash_token(token), user["id"], now, now, now + lifetime, idle,
            1 if payload.remember else 0, ip, (request.headers.get("user-agent") or "")[:200],
        ),
    )
    conn.execute("UPDATE users SET last_login_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ?", (user["id"],))

    response.set_cookie(
        settings.session_cookie, token, max_age=lifetime if payload.remember else None, **_cookie_args(settings)
    )
    csrf_token = _set_csrf_cookie(response, settings)  # rotate the CSRF token across the privilege change
    log.info("login_ok user_id=%s ip=%s", user["id"], ip)
    return {
        "user": {"id": user["id"], "username": user["username"], "email": user["email"], "role": user["role"]},
        "csrfToken": csrf_token,
    }


@router.get("/session")
def session_status(
    request: Request,
    conn: sqlite3.Connection = Depends(get_conn),
    settings: Settings = Depends(get_settings),
) -> dict:
    ctx = load_session(request, conn, settings)
    if ctx is None:
        return {"authenticated": False, "user": None}
    return {"authenticated": True, "user": ctx.user}


@router.post("/logout", dependencies=[Depends(csrf_protect)])
def logout(
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_conn),
    settings: Settings = Depends(get_settings),
) -> dict:
    token = request.cookies.get(settings.session_cookie)
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (security.hash_token(token),))
    for name in (settings.session_cookie, settings.csrf_cookie):
        response.delete_cookie(name, **_cookie_args(settings))
    return {"ok": True}


@me_router.get("/me")
def me(ctx: AuthContext = Depends(require_user)) -> dict:
    """Protected API route: proves a valid server-side session is attached to the request."""
    return {"user": ctx.user, "sessionExpiresAt": ctx.expires_at}
