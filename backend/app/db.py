from __future__ import annotations

import os
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'analyst',
  is_active     INTEGER NOT NULL DEFAULT 1,
  created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash   TEXT PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  idle_timeout INTEGER NOT NULL,
  remember     INTEGER NOT NULL DEFAULT 0,
  ip           TEXT,
  user_agent   TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS login_failures (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ip         TEXT NOT NULL,
  identifier TEXT NOT NULL,
  ts         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_failures_ip    ON login_failures(ip, ts);
CREATE INDEX IF NOT EXISTS idx_failures_ident ON login_failures(identifier, ts);
"""


def _turso_credentials() -> tuple[str, str] | None:
    url = os.environ.get("TURSO_DATABASE_URL", "").strip()
    token = os.environ.get("TURSO_AUTH_TOKEN", "").strip()
    if bool(url) != bool(token):
        raise RuntimeError("Both TURSO_DATABASE_URL and TURSO_AUTH_TOKEN must be set.")
    if url:
        return url, token
    if os.environ.get("VERCEL") == "1":
        raise RuntimeError(
            "Connect a Turso database to this Vercel project so account data is stored durably."
        )
    return None


def connect(path: Path):
    credentials = _turso_credentials()
    if credentials:
        import turso_serverless

        url, token = credentials
        conn = turso_serverless.connect(url, auth_token=token, isolation_level=None)
        conn.row_factory = turso_serverless.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # Autocommit mode; every statement we run is a single atomic write.
    # check_same_thread=False because FastAPI may hop threads inside one request.
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def integrity_errors() -> tuple[type[BaseException], ...]:
    errors: tuple[type[BaseException], ...] = (sqlite3.IntegrityError,)
    try:
        import turso_serverless
    except ImportError:
        return errors
    return (*errors, turso_serverless.IntegrityError)


def init_db(path: Path) -> None:
    if _turso_credentials():
        # The remote database is durable; only connection-local SQLite settings are applied.
        conn = connect(path)
        try:
            conn.executescript(SCHEMA)
        finally:
            conn.close()
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
    finally:
        conn.close()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
