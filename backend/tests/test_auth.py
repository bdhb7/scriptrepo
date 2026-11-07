from datetime import timedelta

from sqlalchemy import select, update

from app.db import new_session
from app.models import AuditLog, UserSession
from app.models.base import utcnow
from app.security.tokens import hash_token
from tests.conftest import PASSWORD, create_user


def _session_cookie_header(response) -> str:
    for header in response.headers.get_list("set-cookie"):
        if header.startswith("__Host-sr_session="):
            return header
    raise AssertionError("session cookie not set")


def test_login_sets_hardened_cookie(api):
    create_user()
    r = api.login("alice@example.com")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["me"]["user"]["email"] == "alice@example.com"
    cookie = _session_cookie_header(r).lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie
    assert "path=/" in cookie
    assert "domain=" not in cookie


def test_session_token_stored_hashed(api):
    create_user()
    api.login("alice@example.com")
    token = api.session_token
    with new_session() as db:
        sess = db.scalar(select(UserSession))
        assert sess.token_hash == hash_token(token)
        assert sess.token_hash != token


def test_me_requires_login(api):
    assert api.get("/api/auth/me").status_code == 401
    create_user()
    api.login("alice@example.com")
    assert api.get("/api/auth/me").status_code == 200


def test_login_email_is_case_insensitive(api):
    create_user()
    assert api.login("Alice@Example.COM").status_code == 200


def test_unknown_email_and_wrong_password_look_identical(api):
    create_user()
    wrong = api.login("alice@example.com", "wrong password here")
    unknown = api.login("nobody@example.com", "wrong password here")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": {"code": "invalid_credentials"}}


def test_invited_and_disabled_users_cannot_login(api):
    create_user("inv@example.com", status="invited", password=None)
    create_user("dis@example.com", status="disabled")
    assert api.login("inv@example.com", PASSWORD).status_code == 401
    assert api.login("dis@example.com", PASSWORD).status_code == 401


def test_lockout_after_failed_attempts(api):
    create_user()
    for _ in range(5):
        assert api.login("alice@example.com", "wrong password here").status_code == 401
    r = api.login("alice@example.com")  # correct password, but locked
    assert r.status_code == 429
    assert r.json()["detail"]["code"] == "too_many_attempts"
    assert int(r.headers["retry-after"]) > 0


def test_lockout_also_applies_to_unknown_email(api):
    for _ in range(5):
        api.login("ghost@example.com", "wrong password here")
    assert api.login("ghost@example.com", "wrong password here").status_code == 429


def test_ip_rate_limit(api, settings_override):
    settings_override(login_ip_limit=3)
    for i in range(3):
        assert api.login(f"u{i}@example.com", "wrong password here").status_code == 401
    assert api.login("u9@example.com", "wrong password here").status_code == 429


def test_failed_and_successful_logins_are_audited(api):
    create_user()
    api.login("alice@example.com", "wrong password here")
    api.login("alice@example.com")
    with new_session() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "auth.login")
                          .order_by(AuditLog.id)).all()
    assert [r.success for r in rows] == [False, True]
    assert rows[0].meta == {"reason": "bad_credentials"}
    assert "password" not in str(rows[0].meta)


def test_csrf_header_required(api):
    create_user()
    r = api.client.post("/api/auth/login",
                        json={"email": "alice@example.com", "password": PASSWORD})
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "csrf_invalid"


def test_csrf_rejects_foreign_origin(api):
    create_user()
    r = api.post("/api/auth/login", json={"email": "alice@example.com", "password": PASSWORD},
                 headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "csrf_origin"


def test_csrf_token_is_bound_to_session(api):
    create_user()
    anon_token = api.csrf()
    api.login("alice@example.com")
    r = api.client.post("/api/auth/logout", headers={"X-CSRF-Token": anon_token})
    assert r.status_code == 403
    assert api.post("/api/auth/logout").status_code == 204


def test_relogin_rotates_session_id(api):
    create_user()
    api.login("alice@example.com")
    first = api.session_token
    api.login("alice@example.com")
    second = api.session_token
    assert first != second
    with new_session() as db:
        old = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(first)))
        assert old.revoked_at is not None and old.revoke_reason == "relogin"


def _age_session(**values):
    with new_session() as db:
        db.execute(update(UserSession).values(**values))
        db.commit()


def test_idle_timeout(api):
    create_user()
    api.login("alice@example.com")
    _age_session(last_seen_at=utcnow() - timedelta(minutes=31))
    assert api.get("/api/auth/me").status_code == 401
    with new_session() as db:
        assert db.scalar(select(UserSession.revoke_reason)) == "idle_timeout"


def test_absolute_timeout(api):
    create_user()
    api.login("alice@example.com")
    _age_session(absolute_expires_at=utcnow() - timedelta(seconds=1))
    assert api.get("/api/auth/me").status_code == 401


def test_logout_revokes_server_side(api):
    create_user()
    api.login("alice@example.com")
    token = api.session_token
    assert api.post("/api/auth/logout").status_code == 204
    # Replaying the old cookie must not work.
    api.client.cookies.set("__Host-sr_session", token)
    assert api.get("/api/auth/me").status_code == 401


def test_reauth_grants_sudo(admin_api):
    _age_session(sudo_until=utcnow() - timedelta(seconds=1))
    r = admin_api.post("/api/admin/users", json={"email": "x@example.com", "display_name": "X"})
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "sudo_required"

    assert admin_api.post("/api/auth/reauth",
                          json={"password": "wrong password here"}).status_code == 401
    r = admin_api.post("/api/auth/reauth", json={"password": PASSWORD})
    assert r.status_code == 200
    assert r.json()["session"]["sudo_until"] is not None
    r = admin_api.post("/api/admin/users", json={"email": "x@example.com", "display_name": "X"})
    assert r.status_code == 201


def test_fresh_login_grants_ten_minute_sudo(admin_api):
    with new_session() as db:
        sess = db.scalar(select(UserSession).where(UserSession.state == "active"))
    assert timedelta(minutes=9) < sess.sudo_until - sess.created_at <= timedelta(minutes=10)


def test_validation_errors_do_not_echo_input(api):
    r = api.post("/api/auth/login", json={"email": "not-an-email", "password": "s3cret-value"})
    assert r.status_code == 422
    assert "s3cret-value" not in r.text
    assert "not-an-email" not in r.text


def test_api_responses_have_security_headers(api):
    r = api.get("/api/auth/csrf")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


def test_healthz_does_not_leak_version(api):
    r = api.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert "server" not in {k.lower() for k in r.headers} or "uvicorn" not in r.headers["server"]
