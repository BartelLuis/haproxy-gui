import base64
import hashlib
import hmac
import os
import stat
import time

import pytest


def test_admin_login_and_token(env):
    auth = env["auth"]
    user = auth.check_credentials("admin", "test123")
    assert user and user["role"] == "admin"
    token = auth.create_token(user)
    assert auth.verify_token(token)["username"] == "admin"
    assert auth.verify_token(token.rstrip("="))["username"] == "admin"
    assert auth.verify_token(token + "x") is None
    assert auth.check_credentials("admin", "falsch") is None


def test_token_contains_session_version(env):
    auth, db = env["auth"], env["db"]
    user = auth.check_credentials("admin", "test123")
    token = auth.create_token(user)
    assert auth.verify_token(token)["token_version"] == 0
    db.execute("UPDATE users SET token_version = 1 WHERE id = ?", (user["id"],))
    # Neu anmeldende Sessions übernehmen die aktuelle Version aus der DB...
    relogin = auth.check_credentials("admin", "test123")
    fresh = auth.create_token(relogin)
    assert auth.verify_token(fresh)["token_version"] == 1
    # ...während Tokens mit alter Version von require_auth abgewiesen werden.
    assert auth.verify_token(token)["token_version"] == 0


def test_login_token_freezes_version_at_credential_check(env):
    """TOCTOU-Regression: Ein laufender Login darf nach einem gleichzeitigen
    Passwortwechsel keine gültige (neu versionierte) Session erhalten."""
    auth, db = env["auth"], env["db"]
    user = auth.check_credentials("admin", "test123")
    assert user["token_version"] == 0

    # Gleichzeitiger Passwortwechsel: Version wird inkrementiert
    db.execute(
        "UPDATE users SET password_hash = ?, token_version = token_version + 1"
        " WHERE id = ?",
        (auth.hash_password("anders12345"), user["id"]),
    )

    # Der noch laufende Login signiert die EINGEFRORENE Version (0)
    token = auth.create_token(user)
    assert auth.verify_token(token)["token_version"] == 0

    # Ein Login mit den neuen Credentials erhält die neue Version
    relogin = auth.check_credentials("admin", "anders12345")
    assert relogin["token_version"] == 1
    assert auth.verify_token(auth.create_token(relogin))["token_version"] == 1


def test_password_change_rate_limit(env):
    """Brute-Force auf das alte Passwort wird auch mit gestohlener Session gedrosselt."""
    from fastapi import HTTPException, Response

    import app.routers.auth_routes as auth_routes

    auth, db = env["auth"], env["db"]
    db.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'viewer')",
        ("ratelimit_user", auth.hash_password("pw12345")),
    )
    uid = db.one("SELECT id FROM users WHERE username = 'ratelimit_user'")["id"]
    body = auth_routes.PasswordChangeIn(old_password="falsch", new_password="neues-passwort-42")
    user = {"id": uid, "username": "ratelimit_user", "role": "viewer"}

    statuses = []
    for _ in range(6):
        try:
            auth_routes.change_password(body, request=None, response=Response(), user=user)
            statuses.append(200)
        except HTTPException as exc:
            statuses.append(exc.status_code)

    assert statuses == [400, 400, 400, 400, 400, 429]


def test_password_change_rejects_concurrent_modification(env, monkeypatch):
    """Optimistic Locking: Wurde die Zeile nach der Prüfung verändert (paralleler
    Passwortwechsel), darf dieser Request nicht mehr schreiben."""
    from fastapi import HTTPException, Response

    import app.routers.auth_routes as auth_routes

    auth, db = env["auth"], env["db"]
    uid = db.one("SELECT id FROM users WHERE username = 'admin'")["id"]
    original_verify = auth.verify_password

    def bump_then_verify(password, stored):
        db.execute(
            "UPDATE users SET token_version = token_version + 1 WHERE id = ?", (uid,)
        )
        return original_verify(password, stored)

    monkeypatch.setattr(auth, "verify_password", bump_then_verify)
    monkeypatch.setattr(auth_routes, "_request_is_secure", lambda request: False)

    with pytest.raises(HTTPException) as exc:
        auth_routes.change_password(
            auth_routes.PasswordChangeIn(old_password="test123", new_password="neues-passwort-42"),
            request=None,
            response=Response(),
            user={"id": uid, "username": "admin", "role": "admin"},
        )
    assert exc.value.status_code == 409


def test_legacy_token_without_version_still_valid(env):
    auth = env["auth"]
    user = auth.check_credentials("admin", "test123")
    exp = int(time.time()) + 3600
    payload = f"{user['id']}:{user['username']}:admin:{exp}"
    sig = hmac.new(auth._get_secret(), payload.encode(), hashlib.sha256).hexdigest()
    token = base64.urlsafe_b64encode(f"{payload}:{sig}".encode()).decode()
    result = auth.verify_token(token)
    assert result is not None
    assert result["username"] == "admin"
    assert result["token_version"] == 0


def test_password_hash_roundtrip(env):
    auth = env["auth"]
    stored = auth.hash_password("geheim42")
    assert stored.startswith("pbkdf2$")
    assert auth.verify_password("geheim42", stored)
    assert not auth.verify_password("falsch", stored)


def test_app_secret_is_persisted_when_not_configured(env, monkeypatch):
    auth, data = env["auth"], env["data"]
    monkeypatch.delenv("APP_SECRET")

    secret = auth._get_secret()
    secret_path = data / "app_secret"

    assert secret_path.read_bytes() == secret
    assert stat.S_IMODE(os.stat(secret_path).st_mode) == 0o600
    auth._secret = None
    assert auth._get_secret() == secret


def test_seed_admin_requires_password(env, monkeypatch):
    auth, db = env["auth"], env["db"]
    db.execute("DELETE FROM users")
    monkeypatch.setattr(auth, "ADMIN_PASSWORD", "")

    import pytest

    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD must be set"):
        auth.seed_admin()
    assert db.one("SELECT id FROM users LIMIT 1") is None


def test_viewer_user(env):
    db, auth = env["db"], env["auth"]
    db.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("view1", auth.hash_password("pw12345"), "viewer"),
    )
    user = auth.check_credentials("view1", "pw12345")
    assert user["role"] == "viewer"
    assert auth.check_credentials("view1", "falsch") is None


def test_api_token_lookup(env):
    db, auth = env["db"], env["auth"]
    raw = "hg_testtoken123"
    db.execute(
        "INSERT INTO api_tokens (name, token_hash, role) VALUES (?, ?, ?)",
        ("ci", hashlib.sha256(raw.encode()).hexdigest(), "operator"),
    )
    user = auth._api_token_user(raw)
    assert user and user["role"] == "operator" and user["username"] == "api:ci"
    assert auth._api_token_user("hg_falsch") is None


def test_role_levels(env):
    auth = env["auth"]
    assert auth.ROLE_LEVEL["viewer"] < auth.ROLE_LEVEL["operator"] < auth.ROLE_LEVEL["admin"]


def test_forwarded_ip_is_ignored_without_trusted_proxy(env, monkeypatch):
    from starlette.requests import Request
    from app.routers.auth_routes import _client_ip

    monkeypatch.delenv("TRUSTED_PROXIES", raising=False)
    request = Request({
        "type": "http",
        "method": "POST",
        "headers": [(b"x-forwarded-for", b"198.51.100.10")],
        "client": ("127.0.0.1", 1234),
        "server": ("test", 80),
        "scheme": "http",
        "path": "/",
        "query_string": b"",
    })
    assert _client_ip(request) == "127.0.0.1"


def test_forwarded_ip_is_used_only_through_trusted_proxy(env, monkeypatch):
    from starlette.requests import Request
    from app.routers.auth_routes import _client_ip

    monkeypatch.setenv("TRUSTED_PROXIES", "127.0.0.1/32")
    request = Request({
        "type": "http",
        "method": "POST",
        "headers": [
            (b"x-forwarded-for", b"2001:db8:1::10, 127.0.0.1"),
        ],
        "client": ("127.0.0.1", 1234),
        "server": ("test", 80),
        "scheme": "http",
        "path": "/",
        "query_string": b"",
    })
    assert _client_ip(request) == "2001:db8:1::10"


def test_login_rate_limit_groups_ipv6_by_64(env):
    from app.routers.auth_routes import _rate_limit_key

    assert _rate_limit_key("2001:db8:1:2::1", "admin") == (
        "2001:db8:1:2::/64|admin"
    )
    assert _rate_limit_key("2001:db8:1:2::abcd", "admin") == (
        "2001:db8:1:2::/64|admin"
    )
    assert _rate_limit_key("::ffff:192.0.2.1", "admin") == (
        "192.0.2.1/32|admin"
    )
