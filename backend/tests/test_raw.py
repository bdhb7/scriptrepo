import hashlib
import os
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, delete, func, select, text, update
from sqlalchemy.exc import ProgrammingError

from app.db import new_session
from app.models import (
    ApiToken,
    EmailOutbox,
    RawCounter,
    Script,
    ScriptVersion,
    ShareLink,
    SystemSetting,
    User,
)
from app.models.base import utcnow
from tests.conftest import create_user, make_token

BASH = "#!/bin/sh\necho v1\n"


@pytest.fixture
def alice(api):
    create_user()
    api.login("alice@example.com")
    return api


@pytest.fixture
def admin(make_api):
    create_user("admin@example.com", role="admin")
    a = make_api()
    assert a.login_full("admin@example.com").json()["status"] == "ok"
    return a


def _script(api, **kw):
    body = {"name": "Hello", "language": "bash", "content": BASH} | kw
    r = api.post("/api/scripts", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _edit(api, s, content, base):
    r = api.patch(f"/api/scripts/{s['id']}", json={"content": content, "base_version": base})
    assert r.status_code == 200, r.text
    return r.json()


def _publish(owner, admin, s):
    req = owner.post(f"/api/scripts/{s['id']}/publish")
    assert req.status_code == 200, req.text
    r = admin.post(f"/api/admin/approvals/{req.json()['id']}/approve")
    assert r.status_code == 200, r.text


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


# --- headers and isolation ---------------------------------------------------------


def test_private_script_needs_credentials(alice, raw):
    s = _script(alice)
    r = raw.get(f"/r/{s['slug']}")
    assert r.status_code == 404 and r.text == "Not found\n"
    # The raw origin never honours the app's session cookie.
    r = raw.get(f"/r/{s['slug']}", cookies={"__Host-sr_session": alice.session_token})
    assert r.status_code == 404


def test_bearer_token_and_security_headers(alice, raw):
    s = _script(alice)
    token = make_token(alice)
    r = raw.get(f"/r/{s['slug']}", headers=_bearer(token))
    assert r.status_code == 200
    assert r.content == BASH.encode()
    h = r.headers
    assert h["content-type"] == "text/plain; charset=utf-8"
    assert h["content-security-policy"] == "default-src 'none'; sandbox"
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer"
    assert h["cache-control"] == "no-store"
    assert h["x-script-sha256"] == hashlib.sha256(BASH.encode()).hexdigest()
    assert h["x-script-version"] == "1"
    assert "set-cookie" not in h
    with new_session() as db:
        assert db.scalar(select(ApiToken.last_used_at)) is not None


def test_token_problems(alice, raw):
    s = _script(alice)
    assert raw.get(f"/r/{s['slug']}", headers=_bearer("sr_nope" + "x" * 30)).status_code == 401
    write_only = make_token(alice, ("scripts:write",))
    assert raw.get(f"/r/{s['slug']}", headers=_bearer(write_only)).status_code == 403
    token = make_token(alice)
    with new_session() as db:
        db.execute(update(ApiToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    r = raw.get(f"/r/{s['slug']}", headers=_bearer(token))
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


def test_token_of_other_user_without_access(alice, make_api, raw):
    s = _script(alice)
    create_user("bob@example.com")
    bob = make_api()
    bob.login("bob@example.com")
    assert raw.get(f"/r/{s['slug']}", headers=_bearer(make_token(bob))).status_code == 404


def test_disabled_user_tokens_stop_working(alice, admin, raw):
    s = _script(alice)
    token = make_token(alice)
    with new_session() as db:
        uid = db.scalar(select(User.id).where(User.email == "alice@example.com"))
    assert admin.post(f"/api/admin/users/{uid}/disable").status_code == 200
    assert raw.get(f"/r/{s['slug']}", headers=_bearer(token)).status_code == 401
    with new_session() as db:
        assert db.scalar(select(ApiToken.revoked_at)) is not None


def test_powershell_bom_bytes_match_hash(alice, raw):
    s = _script(alice, name="ps", language="powershell", content="Write-Host 1\n", bom=True)
    r = raw.get(f"/r/{s['slug']}", headers=_bearer(make_token(alice)))
    assert r.content.startswith(b"\xef\xbb\xbf") and b"\r\n" in r.content
    assert hashlib.sha256(r.content).hexdigest() == r.headers["x-script-sha256"]
    assert 'filename="ps.ps1"' in r.headers["content-disposition"]


# --- versions ----------------------------------------------------------------------


def test_pinned_versions_and_gone(alice, raw):
    s = _script(alice)
    _edit(alice, s, "#!/bin/sh\necho v2\n", 1)
    token = make_token(alice)
    assert raw.get(f"/r/{s['slug']}", headers=_bearer(token)).text == "#!/bin/sh\necho v2\n"
    assert raw.get(f"/r/{s['slug']}@1", headers=_bearer(token)).text == BASH
    assert raw.get(f"/r/{s['slug']}@9", headers=_bearer(token)).status_code == 404
    with new_session() as db:
        db.execute(delete(ScriptVersion).where(ScriptVersion.version == 1))
        db.commit()
    r = raw.get(f"/r/{s['slug']}@1", headers=_bearer(token))
    assert r.status_code == 410


def test_deleted_script_is_gone(alice, raw):
    s = _script(alice)
    token = make_token(alice)
    assert alice.delete(f"/api/scripts/{s['id']}").status_code == 204
    assert raw.get(f"/r/{s['slug']}", headers=_bearer(token)).status_code == 410


def test_old_slug_still_works(alice, raw):
    s = _script(alice)
    alice.patch(f"/api/scripts/{s['id']}", json={"slug": "hello-v2"})
    r = raw.get(f"/r/{s['slug']}", headers=_bearer(make_token(alice)))
    assert r.status_code == 200 and r.text == BASH


@pytest.mark.parametrize("ref", ["UPPER@x", "a@0", "a@-1", "..", "a b", "x" * 120, "a@1@2"])
def test_malformed_refs(raw, ref):
    assert raw.get(f"/r/{ref}").status_code == 404


# --- share links -------------------------------------------------------------------


def test_share_link_access_and_counting(alice, raw):
    s = _script(alice)
    link = alice.post(f"/api/scripts/{s['id']}/links", json={"label": "ops"}).json()
    token = link["token"]
    assert link["raw_url"] == f"https://raw.testserver/r/{s['slug']}?t={token}"
    assert raw.get(f"/r/{s['slug']}?t={token}").text == BASH
    assert raw.get(f"/r/{s['slug']}@1?t={token}").status_code == 200
    with new_session() as db:
        row = db.scalar(select(ShareLink))
        assert row.access_count == 2 and row.token_hash != token
    other = _script(alice, name="Other")
    assert raw.get(f"/r/{other['slug']}?t={token}").status_code == 404
    alice.delete(f"/api/scripts/{s['id']}/links/{link['id']}")
    assert raw.get(f"/r/{s['slug']}?t={token}").status_code == 404


def test_expired_share_link(alice, raw):
    s = _script(alice)
    token = alice.post(f"/api/scripts/{s['id']}/links", json={}).json()["token"]
    with new_session() as db:
        db.execute(update(ShareLink).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    assert raw.get(f"/r/{s['slug']}?t={token}").status_code == 404


# --- public ------------------------------------------------------------------------


def test_public_serves_only_approved_versions(alice, admin, raw):
    s = _script(alice)
    assert raw.get(f"/r/{s['slug']}").status_code == 404  # pending is not public
    _publish(alice, admin, s)
    assert raw.get(f"/r/{s['slug']}").text == BASH

    _edit(alice, s, "#!/bin/sh\necho v2 unreviewed\n", 1)
    # Still v1 for everyone; v2 waits for review.
    assert raw.get(f"/r/{s['slug']}").text == BASH
    assert raw.get(f"/r/{s['slug']}@2").status_code == 404
    assert raw.get(f"/r/{s['slug']}@2", headers=_bearer(make_token(alice))).status_code == 200

    pending = admin.get("/api/admin/approvals").json()
    assert [p["version"] for p in pending] == [2] and pending[0]["kind"] == "update"
    admin.post(f"/api/admin/approvals/{pending[0]['id']}/approve")
    assert raw.get(f"/r/{s['slug']}").text == "#!/bin/sh\necho v2 unreviewed\n"
    assert raw.get(f"/r/{s['slug']}@1").status_code == 200  # approved earlier: stays served


def test_public_switch_off(alice, admin, raw):
    s = _script(alice)
    _publish(alice, admin, s)
    admin.put("/api/admin/settings", json={"public_scripts_enabled": False})
    assert raw.get(f"/r/{s['slug']}").status_code == 404


def test_unpublish(alice, admin, raw):
    s = _script(alice)
    _publish(alice, admin, s)
    assert alice.post(f"/api/scripts/{s['id']}/unpublish").status_code == 204
    assert raw.get(f"/r/{s['slug']}").status_code == 404


# --- counters, abuse, privileges ---------------------------------------------------


def test_raw_counters(alice, raw):
    s = _script(alice)
    token = make_token(alice)
    for _ in range(3):
        raw.get(f"/r/{s['slug']}", headers=_bearer(token))
    with new_session() as db:
        assert db.scalar(select(func.sum(RawCounter.hits))) == 3


def test_failed_lookups_alert_admins_and_block(admin, raw, settings_override):
    settings_override(raw_fail_alert_threshold=3)
    statuses = [raw.get(f"/r/missing-{i}").status_code for i in range(5)]
    assert statuses == [404, 404, 404, 429, 429]
    with new_session() as db:
        alerts = db.scalars(select(EmailOutbox).where(EmailOutbox.template == "admin_alert")).all()
    assert len(alerts) == 1 and "198.51.100.7" in alerts[0].body_text


def test_rate_limit(alice, raw, settings_override):
    settings_override(raw_rate_limit_per_minute=2)
    s = _script(alice)
    token = make_token(alice)
    codes = [raw.get(f"/r/{s['slug']}", headers=_bearer(token)).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_unknown_paths_are_plain_text(raw):
    r = raw.get("/")
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/plain")
    assert raw.get("/healthz").json() == {"status": "ok"}


def test_sr_raw_cannot_read_secrets():
    engine = create_engine(os.environ["RAW_TEST_DATABASE_URL"])
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT id, email, role, status FROM users"))
            for column in ("password_hash", "totp_secret_enc", "webauthn_user_handle"):
                with pytest.raises(ProgrammingError, match="permission denied"):
                    conn.execute(text(f"SELECT {column} FROM users"))  # noqa: S608
                conn.rollback()
            for stmt in ("SELECT * FROM sessions", "SELECT * FROM user_tokens",
                         "SELECT * FROM audit_log", "UPDATE scripts SET name = 'x'",
                         "DELETE FROM script_versions", "SELECT * FROM email_outbox"):
                with pytest.raises(ProgrammingError, match="permission denied"):
                    conn.execute(text(stmt))
                conn.rollback()
    finally:
        engine.dispose()


def test_public_flag_read_by_raw_role(alice, admin, raw):
    s = _script(alice)
    _publish(alice, admin, s)
    with new_session() as db:
        assert db.get(SystemSetting, "public_scripts_enabled") is None  # default applies
        assert db.get(Script, s["id"]).public_version == 1
    assert raw.get(f"/r/{s['slug']}").status_code == 200
