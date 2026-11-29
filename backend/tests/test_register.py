import re

from sqlalchemy import select, update

from app.db import new_session
from app.models import AuditLog, Registration, User
from app.models.base import utcnow
from app.services import settings_store
from tests.conftest import PASSWORD, create_user, outbox

EMAIL = "newbie@example.com"


def _enable(domains: list[str] | None = None) -> None:
    with new_session() as db:
        settings_store.put(db, "self_registration_enabled", True, None)
        if domains is not None:
            settings_store.put(db, "self_registration_domains", domains, None)
        db.commit()


def _start(api, email=EMAIL, name="Newbie"):
    return api.post("/api/auth/register/start",
                    json={"email": email, "display_name": name, "locale": "en"})


def _code(email=EMAIL) -> str:
    match = re.search(r"^\s+(\d{6})$", outbox(email)[-1].body_text, re.M)
    assert match, outbox(email)[-1].body_text
    return match.group(1)


def _complete(api, code, password=PASSWORD, email=EMAIL):
    return api.post("/api/auth/register/complete",
                    json={"email": email, "code": code, "password": password})


def test_disabled_by_default(api):
    assert api.get("/api/config").json()["self_registration_enabled"] is False
    r = _start(api)
    assert r.status_code == 404 and r.json()["detail"]["code"] == "registration_disabled"
    assert _complete(api, "123456").status_code == 404
    assert outbox() == []


def test_full_flow_creates_active_user(api):
    _enable()
    assert api.get("/api/config").json()["self_registration_enabled"] is True
    assert _start(api, email="NewBie@Example.com").status_code == 202
    code = _code()
    # No account until the code is verified.
    with new_session() as db:
        assert db.scalar(select(User).where(User.email == EMAIL)) is None
        row = db.scalar(select(Registration))
        assert code not in row.code_hash

    assert _complete(api, code).status_code == 204
    with new_session() as db:
        user = db.scalar(select(User).where(User.email == EMAIL))
        assert (user.status, user.role, user.display_name) == ("active", "user", "Newbie")
        assert db.scalar(select(Registration)) is None
        assert db.scalar(select(AuditLog).where(AuditLog.action == "user.self_registered"))
    assert api.login_full(EMAIL).json()["status"] == "ok"
    # The code is single use.
    assert _complete(api, code).status_code == 400


def test_code_email_does_not_echo_display_name(api):
    _enable()
    _start(api, name="Click http://evil.example to verify")
    assert "evil.example" not in outbox(EMAIL)[-1].body_text


def test_existing_account_gets_notice_and_same_response(api):
    _enable()
    create_user("alice@example.com")
    known = _start(api, email="alice@example.com")
    unknown = _start(api)
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    body = outbox("alice@example.com")[-1].body_text
    assert "already has an account" in body and "/forgot-password" in body
    with new_session() as db:
        assert db.scalar(select(Registration).where(Registration.email == "alice@example.com")) \
            is None


def test_wrong_code_attempts_are_limited(api):
    _enable()
    _start(api)
    code = _code()
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        assert _complete(api, wrong).status_code == 400
    # The pending registration is gone after too many attempts, even with the right code.
    assert _complete(api, code).status_code == 400
    with new_session() as db:
        assert db.scalar(select(Registration)) is None


def test_expired_code_rejected(api):
    _enable()
    _start(api)
    code = _code()
    with new_session() as db:
        db.execute(update(Registration).values(expires_at=utcnow()))
        db.commit()
    assert _complete(api, code).status_code == 400


def test_weak_password_keeps_code_usable(api):
    _enable()
    _start(api)
    code = _code()
    r = _complete(api, code, password="short")
    assert r.status_code == 422 and "password_too_short" in r.json()["detail"]["errors"]
    assert _complete(api, code).status_code == 204


def test_new_code_replaces_old(api):
    _enable()
    _start(api)
    first = _code()
    _start(api)
    second = _code()
    if first != second:
        assert _complete(api, first).status_code == 400
    assert _complete(api, second).status_code == 204


def test_domain_allowlist(api):
    _enable(domains=["corp.example"])
    r = _start(api)
    assert r.status_code == 422 and r.json()["detail"]["code"] == "email_domain_not_allowed"
    assert _start(api, email="bob@corp.example").status_code == 202


def test_per_address_emails_are_capped(api):
    _enable()
    for _ in range(5):
        assert _start(api).status_code == 202
    assert len(outbox(EMAIL)) == 3


def test_admins_are_alerted(api):
    _enable()
    create_user("admin@example.com", role="admin")
    _start(api)
    _complete(api, _code())
    alerts = [m for m in outbox("admin@example.com") if m.template == "admin_alert"]
    assert alerts and EMAIL in alerts[-1].body_text


def test_admin_settings_toggle_and_domains(admin_api):
    s = admin_api.get("/api/admin/settings").json()
    assert s["self_registration_enabled"] is False and s["self_registration_domains"] == []
    r = admin_api.put("/api/admin/settings", json={
        "self_registration_enabled": True,
        "self_registration_domains": [" @Corp.Example ", "corp.example", "", "sub.corp.example"],
    })
    assert r.status_code == 200, r.text
    assert r.json()["self_registration_domains"] == ["corp.example", "sub.corp.example"]
    assert admin_api.get("/api/config").json()["self_registration_enabled"] is True
    bad = admin_api.put("/api/admin/settings", json={"self_registration_domains": ["not a domain"]})
    assert bad.status_code == 422
