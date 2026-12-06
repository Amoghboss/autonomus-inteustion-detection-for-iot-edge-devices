import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import db, security
from app.config import Settings
from app.main import create_app

ADMIN = {"username": "admin", "email": "admin@sentinel.test", "password": "correct-horse-battery-9"}


@pytest.fixture()
def settings(tmp_path):
    return Settings(
        env="development",
        database_path=tmp_path / "sentinel.db",
        secret_key="test-secret-key-that-is-long-enough-123456",
        cookie_secure=False,
        allowed_origins=("http://localhost:5173",),
    )


@pytest.fixture()
def client(settings):
    app = create_app(settings)
    conn = db.connect(settings.database_path)
    conn.execute(
        "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
        (ADMIN["username"], ADMIN["email"], security.hash_password(ADMIN["password"])),
    )
    conn.close()
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def raw_db(settings):
    conn = db.connect(settings.database_path)
    yield conn
    conn.close()


def csrf_headers(client: TestClient) -> dict:
    token = client.get("/api/auth/csrf").json()["csrfToken"]
    return {"X-CSRF-Token": token}


def do_login(client, identifier=ADMIN["username"], password=ADMIN["password"], remember=False, headers=None):
    return client.post(
        "/api/auth/login",
        json={"identifier": identifier, "password": password, "remember": remember},
        headers=headers if headers is not None else csrf_headers(client),
    )
