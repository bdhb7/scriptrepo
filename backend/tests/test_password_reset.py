import hashlib
from datetime import timedelta

from sqlalchemy import select, update

from app.db import new_session
from app.models import AuditLog, UserToken
from app.models.base import utcnow
from app.security import hibp
from tests.conftest import PASSWORD, create_user, invite_token_for, outbox

NEW_PASSWORD = "a brand new long passphrase"


def _forgot(api, email="alice@example.com"):
    return api.post("/api/auth/password/forgot", json={"email": email})


def test_forgot_password_same_response_for_unknown_email(api):
    create_user()
    known = _forgot(api)
    unknown = _forgot(api, "nobody@example.com")
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert len(outbox("alice@example.com")) == 1
    assert outbox("nobody@example.com") == []


def test_reset_link_uses_fragment_and_stores_hash(api):
    create_user()
    _forgot(api)
    body = outbox("alice@example.com")[0].body_text
    assert "https://testserver/reset-password#token=" in body
    token = invite_token_for("alice@example.com")
    with new_session() as db:
        row = db.scalar(select(UserToken).where(UserToken.purpose == "password_reset"))
        assert row.token_hash != token
        assert row.expires_at - row.created_at <= timedelta(minutes=30, seconds=5)


def test_no_reset_email_for_disabled_or_invited(api):
    create_user("dis@example.com", status="disabled")
    create_user("inv@example.com", status="invited", password=None)
    assert _forgot(api, "dis@example.com").status_code == 202
    assert _forgot(api, "inv@example.com").status_code == 202
    assert outbox() == []


def test_reset_flow_revokes_sessions(api, make_api):
    create_user()
    other = make_api()
    other.login("alice@example.com")
    _forgot(api)
    token = invite_token_for("alice@example.com")

    assert api.post("/api/auth/password/reset/check",
                    json={"token": token}).json()["email"] == "alice@example.com"
    r = api.post("/api/auth/password/reset", json={"token": token, "password": "short"})
    assert r.status_code == 422 and "password_too_short" in r.json()["detail"]["errors"]

    r = api.post("/api/auth/password/reset", json={"token": token, "password": NEW_PASSWORD})
    assert r.status_code == 204
    assert other.get("/api/auth/me").status_code == 401
    assert api.login("alice@example.com", PASSWORD).status_code == 401
    assert api.login("alice@example.com", NEW_PASSWORD).json()["status"] == "ok"
    assert outbox("alice@example.com")[-1].template == "password_changed"
    # single use
    r = api.post("/api/auth/password/reset", json={"token": token, "password": NEW_PASSWORD})
    assert r.status_code == 400


def test_reset_rejects_recent_password(api):
    create_user()
    _forgot(api)
    r = api.post("/api/auth/password/reset",
                 json={"token": invite_token_for("alice@example.com"), "password": PASSWORD})
    assert r.status_code == 422 and r.json()["detail"]["errors"] == ["password_reused"]


def test_expired_reset_token(api):
    create_user()
    _forgot(api)
    with new_session() as db:
        db.execute(update(UserToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    r = api.post("/api/auth/password/reset",
                 json={"token": invite_token_for("alice@example.com"), "password": NEW_PASSWORD})
    assert r.status_code == 400


def test_new_reset_request_invalidates_previous_link(api):
    create_user()
    _forgot(api)
    first = invite_token_for("alice@example.com")
    _forgot(api)
    r = api.post("/api/auth/password/reset/check", json={"token": first})
    assert r.status_code == 400


def test_reset_clears_lockout_but_not_second_factor(api):
    create_user(with_totp=True)
    for _ in range(5):
        api.login("alice@example.com", "wrong password here")
    _forgot(api)
    api.post("/api/auth/password/reset",
             json={"token": invite_token_for("alice@example.com"), "password": NEW_PASSWORD})
    r = api.login("alice@example.com", NEW_PASSWORD)
    assert r.status_code == 200 and r.json()["status"] == "mfa_required"


def test_forgot_is_silently_throttled_per_address(api):
    create_user()
    for _ in range(5):
        assert _forgot(api).status_code == 202
    assert len(outbox("alice@example.com")) == 3
    with new_session() as db:
        throttled = db.scalars(select(AuditLog.meta).where(
            AuditLog.action == "auth.password_forgot")).all()
    assert sum(1 for m in throttled if m.get("throttled")) == 2


def test_forgot_rate_limited_per_ip(api):
    for i in range(10):
        assert _forgot(api, f"u{i}@example.com").status_code == 202
    assert _forgot(api, "u10@example.com").status_code == 429


# --- change password while signed in ----------------------------------------------


def test_change_password(api, make_api):
    create_user()
    api.login("alice@example.com")
    other = make_api()
    other.login("alice@example.com")

    r = api.post("/api/account/password",
                 json={"current_password": "wrong one here", "new_password": NEW_PASSWORD})
    assert r.status_code == 401
    r = api.post("/api/account/password",
                 json={"current_password": PASSWORD, "new_password": PASSWORD})
    assert r.status_code == 422
    r = api.post("/api/account/password",
                 json={"current_password": PASSWORD, "new_password": NEW_PASSWORD})
    assert r.status_code == 200
    assert api.get("/api/auth/me").status_code == 200  # this session stays
    assert other.get("/api/auth/me").status_code == 401  # the others do not
    assert outbox("alice@example.com")[-1].template == "password_changed"


# --- Have I Been Pwned -------------------------------------------------------------


def test_hibp_blocks_breached_password(api, monkeypatch, settings_override):
    settings_override(hibp_enabled="true")
    digest = hashlib.sha1(NEW_PASSWORD.encode(), usedforsecurity=False).hexdigest().upper()
    seen = []

    def fake_range(prefix, timeout):
        seen.append(prefix)
        return f"0000000000000000000000000000000000A:0\r\n{digest[5:]}:42\r\n"

    monkeypatch.setattr(hibp, "_fetch_range", fake_range)
    create_user()
    _forgot(api)
    r = api.post("/api/auth/password/reset",
                 json={"token": invite_token_for("alice@example.com"), "password": NEW_PASSWORD})
    assert r.status_code == 422 and r.json()["detail"]["errors"] == ["password_breached"]
    assert seen == [digest[:5]]  # only the 5-char prefix leaves the server


def test_hibp_padding_entries_are_ignored(monkeypatch, settings_override):
    settings_override(hibp_enabled="true")
    suffix = hashlib.sha1(NEW_PASSWORD.encode(), usedforsecurity=False).hexdigest().upper()[5:]
    monkeypatch.setattr(hibp, "_fetch_range", lambda p, t: f"{suffix}:0\n")
    assert hibp.is_breached(NEW_PASSWORD) is False


def test_hibp_fails_open(monkeypatch, settings_override):
    settings_override(hibp_enabled="true")

    def boom(prefix, timeout):
        raise TimeoutError

    monkeypatch.setattr(hibp, "_fetch_range", boom)
    assert hibp.is_breached(NEW_PASSWORD) is False


def test_hibp_disabled_by_default(monkeypatch):
    called = []
    monkeypatch.setattr(hibp, "_fetch_range", lambda p, t: called.append(p) or "")
    assert hibp.is_breached(NEW_PASSWORD) is False and called == []
