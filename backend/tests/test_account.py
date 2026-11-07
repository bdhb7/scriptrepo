import re
from datetime import timedelta

from sqlalchemy import select, update

from app.db import new_session
from app.models import User, UserSession
from app.models.base import utcnow
from tests.conftest import PASSWORD, create_user, outbox


def _expire_sudo():
    with new_session() as db:
        db.execute(update(UserSession).values(sudo_until=utcnow() - timedelta(seconds=1)))
        db.commit()


def _token_in(email: str, template: str) -> str:
    msg = [m for m in outbox(email) if m.template == template][-1]
    return re.search(r"#token=([A-Za-z0-9_-]+)", msg.body_text).group(1)


# --- profile & sessions ------------------------------------------------------------


def test_update_profile(api):
    create_user()
    api.login("alice@example.com")
    r = api.patch("/api/account/profile", json={"display_name": "Alice A", "locale": "en"})
    assert r.status_code == 200
    assert r.json()["user"]["display_name"] == "Alice A" and r.json()["user"]["locale"] == "en"
    assert api.patch("/api/account/profile", json={"role": "admin"}).status_code == 422


def test_list_and_revoke_sessions(api, make_api):
    create_user()
    api.login("alice@example.com")
    phone = make_api()
    phone.client.headers["user-agent"] = "Phone"
    phone.login("alice@example.com")

    sessions = api.get("/api/account/sessions").json()
    assert len(sessions) == 2
    assert sum(s["current"] for s in sessions) == 1
    other = next(s for s in sessions if not s["current"])
    assert other["user_agent"] == "Phone"

    assert api.delete(f"/api/account/sessions/{other['id']}").status_code == 204
    assert phone.get("/api/auth/me").status_code == 401
    assert len(api.get("/api/account/sessions").json()) == 1


def test_cannot_revoke_someone_elses_session(api, make_api):
    create_user()
    create_user("bob@example.com")
    bob = make_api()
    bob.login("bob@example.com")
    bob_session = bob.get("/api/account/sessions").json()[0]["id"]
    api.login("alice@example.com")
    assert api.delete(f"/api/account/sessions/{bob_session}").status_code == 404
    assert bob.get("/api/auth/me").status_code == 200


def test_revoke_other_sessions(api, make_api):
    create_user()
    api.login("alice@example.com")
    others = [make_api() for _ in range(2)]
    for o in others:
        o.login("alice@example.com")
    assert api.post("/api/account/sessions/revoke-others").json() == {"revoked": 2}
    assert all(o.get("/api/auth/me").status_code == 401 for o in others)
    assert api.get("/api/auth/me").status_code == 200


# --- new device alerts -------------------------------------------------------------


def test_new_device_alert(api, make_api):
    create_user()
    api.login("alice@example.com")  # first ever sign-in: no alert
    assert outbox("alice@example.com") == []
    api.post("/api/auth/logout")
    api.login("alice@example.com")  # same device: no alert
    assert outbox("alice@example.com") == []

    other = make_api()
    other.client.headers["user-agent"] = "Some Other Browser"
    other.login("alice@example.com")
    mails = outbox("alice@example.com")
    assert len(mails) == 1 and mails[0].template == "new_signin"
    assert "Some Other Browser" in mails[0].body_text


def test_lockout_alerts_admins_once(api):
    create_user("admin@example.com", role="admin")
    create_user()
    for _ in range(7):
        api.login("alice@example.com", "wrong password here")
    alerts = [m for m in outbox("admin@example.com") if m.template == "admin_alert"]
    assert len(alerts) == 1 and "alice@example.com" in alerts[0].body_text


def test_new_admin_alerts_other_admins(admin_api):
    create_user("boss@example.com", role="admin")
    admin_api.post("/api/admin/users",
                   json={"email": "new@example.com", "display_name": "New", "role": "admin"})
    assert any(m.template == "admin_alert" for m in outbox("boss@example.com"))
    assert not any(m.template == "admin_alert" for m in outbox("admin@example.com"))


# --- email change ------------------------------------------------------------------


def test_email_change_requires_sudo(api):
    create_user()
    api.login("alice@example.com")
    _expire_sudo()
    r = api.post("/api/account/email", json={"new_email": "alice@new.example.com"})
    assert r.status_code == 403


def test_email_change_flow(api, make_api):
    create_user()
    api.login("alice@example.com")
    r = api.post("/api/account/email", json={"new_email": "Alice@New.example.com"})
    assert r.status_code == 202
    notice = outbox("alice@example.com")[-1]
    assert notice.template == "email_change_notice" and "alice@new.example.com" in notice.body_text
    assert "/emergency-lock#token=" in notice.body_text
    token = _token_in("alice@new.example.com", "email_change_confirm")

    # Not changed until confirmed.
    assert api.get("/api/auth/me").json()["user"]["email"] == "alice@example.com"

    anon = make_api()
    r = anon.post("/api/auth/email/confirm", json={"token": token})
    assert r.status_code == 200 and r.json() == {"email": "alice@new.example.com"}
    assert api.get("/api/auth/me").status_code == 401  # sessions revoked
    assert anon.login("alice@example.com").status_code == 401
    assert anon.login("alice@new.example.com").json()["status"] == "ok"
    changed = outbox("alice@example.com")[-1]
    assert changed.template == "email_changed" and "/emergency-lock#token=" in changed.body_text
    assert anon.post("/api/auth/email/confirm", json={"token": token}).status_code == 400


def test_email_change_to_taken_address(api):
    create_user()
    create_user("bob@example.com")
    api.login("alice@example.com")
    r = api.post("/api/account/email", json={"new_email": "bob@example.com"})
    assert r.status_code == 202  # does not reveal that bob exists
    assert outbox("bob@example.com")[-1].template == "email_change_taken"
    assert "#token=" not in outbox("bob@example.com")[-1].body_text


def test_email_change_same_address(api):
    create_user()
    api.login("alice@example.com")
    assert api.post("/api/account/email",
                    json={"new_email": "alice@example.com"}).status_code == 409


def test_emergency_lock_before_confirmation(api, make_api):
    create_user("admin@example.com", role="admin")
    create_user()
    api.login("alice@example.com")
    api.post("/api/account/email", json={"new_email": "attacker@evil.example.com"})
    lock = _token_in("alice@example.com", "email_change_notice")
    confirm = _token_in("attacker@evil.example.com", "email_change_confirm")

    anon = make_api()
    assert anon.post("/api/auth/emergency-lock/check",
                     json={"token": lock}).json() == {"email": "alice@example.com"}
    assert anon.post("/api/auth/emergency-lock", json={"token": lock}).status_code == 204
    assert api.get("/api/auth/me").status_code == 401
    assert anon.post("/api/auth/email/confirm", json={"token": confirm}).status_code == 400
    with new_session() as db:
        user = db.scalar(select(User).where(User.email == "alice@example.com"))
        assert user.status == "disabled"
    assert any(m.template == "admin_alert" for m in outbox("admin@example.com"))
    assert anon.post("/api/auth/emergency-lock", json={"token": lock}).status_code == 400


def test_emergency_lock_after_confirmation_restores_email(api, make_api):
    create_user()
    api.login("alice@example.com")
    api.post("/api/account/email", json={"new_email": "attacker@evil.example.com"})
    confirm = _token_in("attacker@evil.example.com", "email_change_confirm")
    anon = make_api()
    anon.post("/api/auth/email/confirm", json={"token": confirm})
    attacker = make_api()
    assert attacker.login("attacker@evil.example.com", PASSWORD).json()["status"] == "ok"

    lock = _token_in("alice@example.com", "email_changed")
    assert anon.post("/api/auth/emergency-lock", json={"token": lock}).status_code == 204
    assert attacker.get("/api/auth/me").status_code == 401
    with new_session() as db:
        user = db.scalar(select(User).where(User.email == "alice@example.com"))
        assert user is not None and user.status == "disabled"


def test_invalid_tokens_rejected(api):
    for path in ("/api/auth/email/confirm", "/api/auth/emergency-lock",
                 "/api/auth/password/reset/check"):
        r = api.post(path, json={"token": "x" * 43})
        assert r.status_code == 400, path

