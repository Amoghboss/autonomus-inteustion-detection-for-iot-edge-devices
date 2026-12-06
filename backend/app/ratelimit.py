"""Failed-login throttling, persisted in SQLite so it survives restarts and multiple workers.

Three overlapping buckets over a sliding window, checked *before* any password work:
  - one client trying one account      (slows targeted guessing)
  - one account, from anywhere         (slows distributed guessing)
  - one client, any account            (slows credential stuffing)
Only failures count. A successful sign-in clears that client/account pair.
"""
from __future__ import annotations

import math
import sqlite3
import time

WINDOW_SECONDS = 15 * 60
PAIR_LIMIT = 5      # same client + same account
IDENT_LIMIT = 10    # same account, any client
IP_LIMIT = 20       # same client, any account


def _bucket_wait(conn: sqlite3.Connection, where: str, params: tuple, limit: int, now: int) -> int:
    rows = conn.execute(
        f"SELECT ts FROM login_failures WHERE {where} AND ts > ? ORDER BY ts ASC",
        (*params, now - WINDOW_SECONDS),
    ).fetchall()
    if len(rows) < limit:
        return 0
    # The bucket frees up when enough old failures slide out of the window.
    release_ts = rows[len(rows) - limit]["ts"] + WINDOW_SECONDS
    return max(1, release_ts - now)


def blocked_for(conn: sqlite3.Connection, ip: str, identifier: str, now: int | None = None) -> int:
    """Seconds until another attempt is allowed, or 0 if the attempt may proceed."""
    now = now or int(time.time())
    return max(
        _bucket_wait(conn, "ip = ? AND identifier = ?", (ip, identifier), PAIR_LIMIT, now),
        _bucket_wait(conn, "identifier = ?", (identifier,), IDENT_LIMIT, now),
        _bucket_wait(conn, "ip = ?", (ip,), IP_LIMIT, now),
    )


def record_failure(conn: sqlite3.Connection, ip: str, identifier: str, now: int | None = None) -> None:
    now = now or int(time.time())
    conn.execute("DELETE FROM login_failures WHERE ts <= ?", (now - WINDOW_SECONDS,))
    conn.execute("INSERT INTO login_failures (ip, identifier, ts) VALUES (?, ?, ?)", (ip, identifier, now))


def clear(conn: sqlite3.Connection, ip: str, identifier: str) -> None:
    conn.execute("DELETE FROM login_failures WHERE ip = ? AND identifier = ?", (ip, identifier))


def minutes(seconds: int) -> int:
    return max(1, math.ceil(seconds / 60))
