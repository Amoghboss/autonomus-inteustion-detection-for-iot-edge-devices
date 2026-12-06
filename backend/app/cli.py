"""One-time administration commands.

    python -m app.cli create-admin --username admin --email admin@example.com
    python -m app.cli reset-password --username admin

The password is read from SENTINEL_ADMIN_PASSWORD / SENTINEL_NEW_PASSWORD when set
(for scripted setup) and otherwise prompted for without echo. It is never printed,
never accepted as a command-line argument, and only its Argon2id hash is stored.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sqlite3
import sys

from . import db, security
from .config import load_settings


def _fail(message: str) -> "None":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def _password(env_name: str) -> str:
    value = os.environ.get(env_name)
    if value:
        return value
    if not sys.stdin.isatty():
        _fail(f"no terminal available; set {env_name} in the environment.")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Confirm password: "):
        _fail("passwords did not match.")
    return first


def create_admin(args: argparse.Namespace) -> None:
    username = (args.username or os.environ.get("SENTINEL_ADMIN_USERNAME", "")).strip()
    email = (args.email or os.environ.get("SENTINEL_ADMIN_EMAIL", "")).strip()
    if not username or len(username) > 64 or any(c.isspace() or c == "@" for c in username):
        _fail("username is required (max 64 characters, no spaces or '@').")
    if not security.valid_email(email):
        _fail("a valid email address is required.")
    password = _password("SENTINEL_ADMIN_PASSWORD")
    problem = security.password_problem(password, username)
    if problem:
        _fail(problem)

    settings = load_settings(strict=False)
    db.init_db(settings.database_path)
    conn = db.connect(settings.database_path)
    try:
        conn.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
            (username, email, security.hash_password(password)),
        )
    except sqlite3.IntegrityError:
        _fail("a user with that username or email already exists.")
    finally:
        conn.close()
    print(f"Administrator '{username}' created.")


def reset_password(args: argparse.Namespace) -> None:
    settings = load_settings(strict=False)
    db.init_db(settings.database_path)
    conn = db.connect(settings.database_path)
    try:
        user = conn.execute("SELECT id, username FROM users WHERE username = ?", (args.username.strip(),)).fetchone()
        if user is None:
            _fail("no such user.")
        password = _password("SENTINEL_NEW_PASSWORD")
        problem = security.password_problem(password, user["username"])
        if problem:
            _fail(problem)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (security.hash_password(password), user["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))  # sign out everywhere
    finally:
        conn.close()
    print(f"Password updated for '{args.username}'. Existing sessions were ended.")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="app.cli", description="SENTINEL administration")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-admin", help="create the first administrator")
    p.add_argument("--username")
    p.add_argument("--email")
    p.set_defaults(func=create_admin)

    p = sub.add_parser("reset-password", help="set a new password for a user and end their sessions")
    p.add_argument("--username", required=True)
    p.set_defaults(func=reset_password)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
