import csv
import io

import pytest
from sqlalchemy import select

from app.db import new_session
from app.models import User, UserSession
from app.services.users import InvariantError, disable_user, ensure_not_last_admin
from tests.conftest import create_user


def _uid(email: str) -> str:
    with new_session() as db:
        return str(db.scalar(select(User.id).where(User.email == email)))


def test_list_users(admin_api):
    create_user("alice@example.com")
    r = admin_api.get("/api/admin/users", params={"q": "alice"})
    assert r.status_code == 200
    assert [u["email"] for u in r.json()["items"]] == ["alice@example.com"]


def test_regular_user_has_no_admin_access(api):
    create_user()
    api.login("alice@example.com")
    assert api.get("/api/admin/users").status_code == 403


def test_cannot_disable_or_demote_self(admin_api):
    me = _uid("admin@example.com")
    assert admin_api.post(f"/api/admin/users/{me}/disable").status_code == 409
    assert admin_api.patch(f"/api/admin/users/{me}", json={"role": "user"}).status_code == 409
    assert admin_api.delete(f"/api/admin/users/{me}").status_code == 409


def test_last_active_admin_invariant():
    admin = create_user("solo@example.com", role="admin")
    with new_session() as db:
        user = db.get(User, admin.id)
        with pytest.raises(InvariantError):
            ensure_not_last_admin(db, user)
        with pytest.raises(InvariantError):
            disable_user(db, user)


def test_disable_kills_sessions_immediately(admin_api, make_api):
    create_user()
    alice = make_api()
    alice.login("alice@example.com")
    assert alice.get("/api/auth/me").status_code == 200

    r = admin_api.post(f"/api/admin/users/{_uid('alice@example.com')}/disable")
    assert r.status_code == 200 and r.json()["status"] == "disabled"
    assert alice.get("/api/auth/me").status_code == 401
    assert alice.login("alice@example.com").status_code == 401


def test_enable_restores_access(admin_api):
    create_user(status="disabled")
    uid = _uid("alice@example.com")
    assert admin_api.post(f"/api/admin/users/{uid}/enable").json()["status"] == "active"


def test_role_change_rotates_sessions(admin_api, make_api):
    create_user()
    alice = make_api()
    alice.login("alice@example.com")
    r = admin_api.patch(f"/api/admin/users/{_uid('alice@example.com')}", json={"role": "admin"})
    assert r.status_code == 200
    assert r.json()["role"] == "admin" and r.json()["mfa_required"] is True
    assert alice.get("/api/auth/me").status_code == 401
    with new_session() as db:
        reasons = db.scalars(select(UserSession.revoke_reason)).all()
    assert "role_changed" in reasons


def test_admin_mfa_cannot_be_unrequired(admin_api):
    create_user("boss@example.com", role="admin")
    r = admin_api.patch(f"/api/admin/users/{_uid('boss@example.com')}",
                        json={"mfa_required": False})
    assert r.status_code == 409


def test_unlock_clears_lockout(admin_api, make_api):
    create_user()
    alice = make_api()
    for _ in range(5):
        alice.login("alice@example.com", "wrong password here")
    uid = _uid("alice@example.com")
    assert admin_api.get(f"/api/admin/users/{uid}").json()["locked"] is True
    assert admin_api.post(f"/api/admin/users/{uid}/unlock").json()["locked"] is False
    assert alice.login("alice@example.com").status_code == 200


def test_delete_user(admin_api):
    create_user()
    uid = _uid("alice@example.com")
    assert admin_api.delete(f"/api/admin/users/{uid}").status_code == 204
    assert admin_api.get(f"/api/admin/users/{uid}").status_code == 404


def test_admin_ip_allowlist(admin_api, settings_override):
    settings_override(admin_allowed_cidrs="10.0.0.0/8")
    r = admin_api.get("/api/admin/users")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "admin_ip_not_allowed"

    # Spoofed X-Forwarded-For from an untrusted peer is ignored...
    r = admin_api.get("/api/admin/users", headers={"X-Forwarded-For": "10.1.2.3"})
    assert r.status_code == 403

    # ...but honoured when the peer is a trusted reverse proxy.
    settings_override(admin_allowed_cidrs="10.0.0.0/8", trusted_proxies="203.0.113.0/24")
    r = admin_api.get("/api/admin/users", headers={"X-Forwarded-For": "10.1.2.3"})
    assert r.status_code == 200


def test_settings_roundtrip(admin_api):
    assert admin_api.get("/api/admin/settings").json()["public_scripts_enabled"] is True
    r = admin_api.put("/api/admin/settings", json={"public_scripts_enabled": False})
    assert r.json()["public_scripts_enabled"] is False
    assert admin_api.put("/api/admin/settings", json={"bogus": 1}).status_code == 422


def test_audit_list_and_csv(admin_api):
    admin_api.post("/api/admin/users", json={"email": "bob@example.com", "display_name": "B"})
    r = admin_api.get("/api/admin/audit", params={"action": "user."})
    assert r.status_code == 200
    assert any(i["action"] == "user.invited" for i in r.json()["items"])

    r = admin_api.get("/api/admin/audit.csv")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][:4] == ["id", "ts", "actor_email", "action"]
    assert any(row[3] == "auth.login" for row in rows[1:])


def test_csv_formula_injection_escaped():
    from app.api.admin import _csv_cell

    assert _csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert _csv_cell("+1") == "'+1"
    assert _csv_cell("normal") == "normal"


def test_audit_action_list(admin_api):
    admin_api.post("/api/admin/users", json={"email": "z@example.com", "display_name": "Z"})
    actions = admin_api.get("/api/admin/audit/actions").json()
    assert "auth.login" in actions and "user.invited" in actions
    assert actions == sorted(set(actions))
