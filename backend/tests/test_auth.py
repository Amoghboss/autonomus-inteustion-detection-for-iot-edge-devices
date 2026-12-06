import time

import pytest

from app import cli, ratelimit, security
from tests.conftest import ADMIN, csrf_headers, do_login


# --- CSRF / origin --------------------------------------------------------------------

def test_csrf_endpoint_sets_cookie_and_returns_matching_signed_token(client, settings):
    r = client.get("/api/auth/csrf")
    assert r.status_code == 200
    token = r.json()["csrfToken"]
    assert client.cookies.get(settings.csrf_cookie) == token
    assert "httponly" in r.headers["set-cookie"].lower()
    assert security.csrf_valid(settings.secret_key, token, token)


def test_login_without_csrf_header_is_rejected(client):
    client.get("/api/auth/csrf")
    r = do_login(client, headers={})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_invalid"


def test_login_with_forged_csrf_token_is_rejected(client):
    client.get("/api/auth/csrf")
    forged = security.new_csrf_token("attacker-guessed-secret")
    client.cookies.set("sentinel_csrf", forged)
    r = do_login(client, headers={"X-CSRF-Token": forged})
    assert r.status_code == 403


def test_login_from_foreign_origin_is_rejected(client):
    headers = {**csrf_headers(client), "Origin": "https://evil.example"}
    r = do_login(client, headers=headers)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "origin_not_allowed"


def test_login_from_allowed_origin_succeeds(client):
    headers = {**csrf_headers(client), "Origin": "http://localhost:5173"}
    assert do_login(client, headers=headers).status_code == 200


# --- Credentials ----------------------------------------------------------------------

def test_wrong_password_and_unknown_user_get_the_same_generic_error(client):
    wrong = do_login(client, password="not-the-password-123")
    unknown = do_login(client, identifier="nobody", password="not-the-password-123")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert wrong.json()["error"]["code"] == "invalid_credentials"


def test_successful_login_with_username_email_and_mixed_case(client):
    assert do_login(client, identifier="admin").status_code == 200
    client.cookies.clear()
    assert do_login(client, identifier="ADMIN@Sentinel.test").status_code == 200


def test_login_response_never_contains_the_password_hash(client):
    body = do_login(client).text
    assert "argon2" not in body and ADMIN["password"] not in body


def test_inactive_account_cannot_sign_in(client, raw_db):
    raw_db.execute("UPDATE users SET is_active = 0")
    assert do_login(client).status_code == 401


def test_oversized_password_is_rejected_before_hashing(client):
    r = do_login(client, password="x" * 5000)
    assert r.status_code == 422


# --- Storage --------------------------------------------------------------------------

def test_password_is_stored_as_argon2id_and_never_in_plaintext(client, raw_db):
    do_login(client)
    stored = raw_db.execute("SELECT password_hash FROM users").fetchone()["password_hash"]
    assert stored.startswith("$argon2id$")
    dump = "\n".join(raw_db.iterdump())
    assert ADMIN["password"] not in dump


def test_session_token_is_stored_only_as_a_hash(client, raw_db, settings):
    do_login(client)
    cookie = client.cookies.get(settings.session_cookie)
    tokens = [r["token_hash"] for r in raw_db.execute("SELECT token_hash FROM sessions")]
    assert cookie not in tokens
    assert security.hash_token(cookie) in tokens


# --- Sessions -------------------------------------------------------------------------

def test_session_cookie_flags_and_protected_route(client, settings):
    r = do_login(client)
    cookie_header = [v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith(settings.session_cookie)][0]
    low = cookie_header.lower()
    assert "httponly" in low and "samesite=strict" in low and "max-age" not in low
    assert client.get("/api/auth/session").json()["authenticated"] is True
    me = client.get("/api/me")
    assert me.status_code == 200 and me.json()["user"]["username"] == "admin"


def test_remember_me_sets_a_persistent_cookie(client, settings):
    r = do_login(client, remember=True)
    cookie_header = [v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith(settings.session_cookie)][0]
    assert f"max-age={settings.session_remember[0]}" in cookie_header.lower()


def test_protected_route_requires_a_session(client):
    r = client.get("/api/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "not_authenticated"
    assert client.get("/api/auth/session").json() == {"authenticated": False, "user": None}


def test_login_rotates_session_token_and_csrf_token(client, settings):
    first_csrf = client.get("/api/auth/csrf").json()["csrfToken"]
    r = do_login(client, headers={"X-CSRF-Token": first_csrf})
    assert r.json()["csrfToken"] != first_csrf
    old_session = client.cookies.get(settings.session_cookie)
    do_login(client, headers={"X-CSRF-Token": r.json()["csrfToken"]})
    assert client.cookies.get(settings.session_cookie) != old_session


def test_logout_invalidates_the_session_even_if_the_cookie_is_replayed(client, settings):
    login = do_login(client)
    stolen = client.cookies.get(settings.session_cookie)
    out = client.post("/api/auth/logout", headers={"X-CSRF-Token": login.json()["csrfToken"]})
    assert out.status_code == 200
    assert client.get("/api/me").status_code == 401
    client.cookies.set(settings.session_cookie, stolen)
    assert client.get("/api/me").status_code == 401


def test_logout_requires_csrf(client):
    do_login(client)
    assert client.post("/api/auth/logout").status_code == 403
    assert client.get("/api/me").status_code == 200


def test_expired_session_is_rejected_and_purged(client, raw_db):
    do_login(client)
    raw_db.execute("UPDATE sessions SET expires_at = ?", (int(time.time()) - 5,))
    assert client.get("/api/me").status_code == 401
    assert raw_db.execute("SELECT COUNT(*) AS n FROM sessions").fetchone()["n"] == 0


def test_idle_session_is_rejected(client, raw_db):
    do_login(client)
    raw_db.execute("UPDATE sessions SET last_seen_at = ?", (int(time.time()) - 3 * 3600,))
    assert client.get("/api/me").status_code == 401


def test_disabling_a_user_ends_their_session(client, raw_db):
    do_login(client)
    raw_db.execute("UPDATE users SET is_active = 0")
    assert client.get("/api/me").status_code == 401


# --- Rate limiting --------------------------------------------------------------------

def test_repeated_failures_are_throttled_even_for_the_right_password(client):
    for _ in range(ratelimit.PAIR_LIMIT):
        assert do_login(client, password="wrong-password-123").status_code == 401
    blocked = do_login(client, password="wrong-password-123")
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0
    assert blocked.json()["error"]["code"] == "rate_limited"
    assert do_login(client).status_code == 429  # correct password, still blocked


def test_throttle_applies_to_unknown_accounts_too(client):
    for _ in range(ratelimit.PAIR_LIMIT):
        do_login(client, identifier="ghost", password="wrong-password-123")
    assert do_login(client, identifier="ghost", password="wrong-password-123").status_code == 429


def test_successful_login_clears_earlier_failures(client):
    for _ in range(ratelimit.PAIR_LIMIT - 1):
        do_login(client, password="wrong-password-123")
    assert do_login(client).status_code == 200
    client.cookies.clear()
    for _ in range(ratelimit.PAIR_LIMIT - 1):
        assert do_login(client, password="wrong-password-123").status_code == 401


def test_throttle_releases_after_the_window(client, raw_db):
    for _ in range(ratelimit.PAIR_LIMIT):
        do_login(client, password="wrong-password-123")
    raw_db.execute("UPDATE login_failures SET ts = ts - ?", (ratelimit.WINDOW_SECONDS + 1,))
    assert do_login(client).status_code == 200


# --- Admin CLI ------------------------------------------------------------------------

def test_cli_creates_admin_from_env_and_hashes_password(monkeypatch, tmp_path, capsys):
    path = tmp_path / "cli.db"
    monkeypatch.setenv("SENTINEL_DATABASE_PATH", str(path))
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "a-very-long-secret-passphrase")
    cli.main(["create-admin", "--username", "root", "--email", "root@sentinel.test"])
    out = capsys.readouterr().out
    assert "root" in out and "passphrase" not in out
    from app import db
    row = db.connect(path).execute("SELECT password_hash, role FROM users WHERE username='root'").fetchone()
    assert row["role"] == "admin" and row["password_hash"].startswith("$argon2id$")


def test_cli_rejects_weak_passwords_and_duplicates(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATABASE_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "short")
    with pytest.raises(SystemExit):
        cli.main(["create-admin", "--username", "root", "--email", "root@sentinel.test"])
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "a-very-long-secret-passphrase")
    cli.main(["create-admin", "--username", "root", "--email", "root@sentinel.test"])
    with pytest.raises(SystemExit):
        cli.main(["create-admin", "--username", "root", "--email", "other@sentinel.test"])


def test_cli_reset_password_ends_existing_sessions(client, monkeypatch, settings, raw_db):
    do_login(client)
    monkeypatch.setenv("SENTINEL_DATABASE_PATH", str(settings.database_path))
    monkeypatch.setenv("SENTINEL_NEW_PASSWORD", "brand-new-passphrase-42")
    cli.main(["reset-password", "--username", "admin"])
    assert client.get("/api/me").status_code == 401
    client.cookies.clear()
    assert do_login(client, password="brand-new-passphrase-42").status_code == 200
