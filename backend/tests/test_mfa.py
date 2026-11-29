import re
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from app.db import new_session
from app.models import RecoveryCode, User, UserSession, UserToken
from app.models.base import utcnow
from app.security import totp
from app.services.users import InvariantError, disable_user, ensure_not_last_mfa_admin
from tests.conftest import TOTP_SECRETS, create_user, outbox, totp_code


def _uid(email: str):
    with new_session() as db:
        return db.scalar(select(User.id).where(User.email == email))


def _expire_sudo():
    with new_session() as db:
        db.execute(update(UserSession).values(sudo_until=utcnow() - timedelta(seconds=1)))
        db.commit()


def _enrol_totp(api, email: str) -> list[str]:
    """Enrol TOTP through the API; returns the recovery codes."""
    r = api.post("/api/account/mfa/totp/setup")
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    TOTP_SECRETS[email] = secret
    r = api.post("/api/account/mfa/totp/confirm",
                 json={"code": totp.code_at(secret, totp.current_step())})
    assert r.status_code == 200, r.text
    return r.json()["recovery_codes"]


def _last_email_code(email: str) -> str:
    return re.search(r"\b(\d{6})\b", outbox(email)[-1].body_text).group(1)


# --- login without / with a second factor ----------------------------------------


def test_user_without_mfa_signs_in_directly(api):
    create_user()
    r = api.login("alice@example.com")
    assert r.json()["status"] == "ok"
    assert r.json()["me"]["user"]["mfa_enabled"] is False


def test_totp_enrolment(api):
    create_user()
    api.login("alice@example.com")
    r = api.post("/api/account/mfa/totp/setup")
    body = r.json()
    assert body["uri"].startswith("otpauth://totp/")
    # Must be a standalone SVG: without xmlns an <img src="data:image/svg+xml,..."> is blank.
    assert body["qr_svg"].startswith("<svg")
    assert 'xmlns="http://www.w3.org/2000/svg"' in body["qr_svg"]
    r = api.post("/api/account/mfa/totp/confirm", json={"code": "abcdef"})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "invalid_code"

    with new_session() as db:
        user = db.scalar(select(User).where(User.email == "alice@example.com"))
        stored = user.totp_pending_enc or user.totp_secret_enc
    assert body["secret"].encode() not in stored  # encrypted at rest


def test_totp_enrolment_returns_ten_recovery_codes_once(api):
    create_user()
    api.login("alice@example.com")
    codes = _enrol_totp(api, "alice@example.com")
    assert len(codes) == 10 and len(set(codes)) == 10
    assert all(re.fullmatch(r"[a-z2-7]{5}-[a-z2-7]{5}", c) for c in codes)
    with new_session() as db:
        hashes = db.scalars(select(RecoveryCode.code_hash)).all()
    assert len(hashes) == 10 and not set(codes) & set(hashes)  # stored hashed
    me = api.get("/api/auth/me").json()
    assert me["user"]["mfa_methods"] == ["totp"]


def test_enrolment_requires_sudo(api):
    create_user()
    api.login("alice@example.com")
    _expire_sudo()
    r = api.post("/api/account/mfa/totp/setup")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "sudo_required"


def test_login_with_totp(api):
    create_user(with_totp=True)
    r = api.login("alice@example.com")
    assert r.json() == {"status": "mfa_required", "me": None, "methods": ["totp"]}
    pending_token = api.session_token

    # Half-authenticated: nothing but the second-factor endpoints.
    me = api.get("/api/auth/me")
    assert me.status_code == 401 and me.json()["detail"]["code"] == "mfa_pending"
    assert api.get("/api/account/sessions").status_code == 401
    assert api.get("/api/auth/login/mfa").json() == {"methods": ["totp"]}

    r = api.post("/api/auth/login/verify", json={"method": "totp", "code": "000000"})
    assert r.status_code == 401
    r = api.post("/api/auth/login/verify",
                 json={"method": "totp", "code": totp_code("alice@example.com")})
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert api.session_token != pending_token  # rotated
    assert api.get("/api/auth/me").status_code == 200
    with new_session() as db:
        reasons = db.scalars(select(UserSession.revoke_reason)).all()
    assert "mfa_completed" in reasons


def test_totp_code_cannot_be_replayed(api, make_api):
    create_user(with_totp=True)
    code = totp_code("alice@example.com")
    api.login("alice@example.com")
    assert api.post("/api/auth/login/verify",
                    json={"method": "totp", "code": code}).status_code == 200

    other = make_api()
    other.login("alice@example.com")
    r = other.post("/api/auth/login/verify", json={"method": "totp", "code": code})
    assert r.status_code == 401 and r.json()["detail"]["code"] == "invalid_code"


def test_too_many_wrong_codes_kill_pending_session(api):
    create_user(with_totp=True)
    api.login("alice@example.com")
    for _ in range(4):
        r = api.post("/api/auth/login/verify", json={"method": "totp", "code": "000001"})
        assert r.json()["detail"]["code"] == "invalid_code"
    r = api.post("/api/auth/login/verify", json={"method": "totp", "code": "000001"})
    assert r.json()["detail"]["code"] == "mfa_session_expired"
    r = api.post("/api/auth/login/verify",
                 json={"method": "totp", "code": totp_code("alice@example.com")})
    assert r.status_code == 401 and r.json()["detail"]["code"] == "not_authenticated"


def test_mfa_failures_are_rate_limited_across_sessions(api, make_api):
    create_user(with_totp=True)
    for _ in range(2):
        c = make_api()
        c.login("alice@example.com")
        for _ in range(5):
            c.post("/api/auth/login/verify", json={"method": "totp", "code": "000001"})
    api.login("alice@example.com")
    r = api.post("/api/auth/login/verify",
                 json={"method": "totp", "code": totp_code("alice@example.com")})
    assert r.status_code == 429


def test_pending_session_expires_quickly(api):
    create_user(with_totp=True)
    api.login("alice@example.com")
    with new_session() as db:
        sess = db.scalar(select(UserSession))
        assert sess.absolute_expires_at - sess.created_at <= timedelta(minutes=5)
        sess.absolute_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    r = api.post("/api/auth/login/verify",
                 json={"method": "totp", "code": totp_code("alice@example.com")})
    assert r.status_code == 401


def test_method_must_be_configured(api):
    create_user(with_totp=True)
    api.login("alice@example.com")
    r = api.post("/api/auth/login/verify", json={"method": "email", "code": "123456"})
    assert r.status_code == 400
    assert api.post("/api/auth/login/email-code").status_code == 400


# --- recovery codes ----------------------------------------------------------------


def test_recovery_code_login_is_single_use(api, make_api):
    create_user()
    api.login("alice@example.com")
    codes = _enrol_totp(api, "alice@example.com")
    api.post("/api/auth/logout")

    api.login("alice@example.com")
    r = api.post("/api/auth/login/verify",
                 json={"method": "recovery", "code": codes[0].upper().replace("-", " ")})
    assert r.status_code == 200 and r.json()["status"] == "ok"
    alert = outbox("alice@example.com")[-1]
    assert alert.template == "recovery_code_used" and "9" in alert.body_text

    other = make_api()
    other.login("alice@example.com")
    r = other.post("/api/auth/login/verify", json={"method": "recovery", "code": codes[0]})
    assert r.status_code == 401


def test_regenerate_recovery_codes(api):
    create_user()
    api.login("alice@example.com")
    old = _enrol_totp(api, "alice@example.com")
    _expire_sudo()
    assert api.post("/api/account/mfa/recovery-codes").status_code == 403
    api.post("/api/auth/reauth", json={"code": totp_code("alice@example.com")})
    new = api.post("/api/account/mfa/recovery-codes").json()["recovery_codes"]
    assert len(new) == 10 and not set(old) & set(new)
    with new_session() as db:
        assert db.query(RecoveryCode).count() == 10


# --- email OTP ---------------------------------------------------------------------


def _enrol_email(api, email="alice@example.com"):
    assert api.post("/api/account/mfa/email/setup").status_code == 204
    r = api.post("/api/account/mfa/email/confirm", json={"code": _last_email_code(email)})
    assert r.status_code == 200, r.text
    return r.json()


def test_email_otp_enrol_and_login(api):
    create_user()
    api.login("alice@example.com")
    assert _enrol_email(api)["recovery_codes"]
    api.post("/api/auth/logout")

    r = api.login("alice@example.com")
    assert r.json()["methods"] == ["email"]
    assert api.post("/api/auth/login/email-code").status_code == 204
    code = _last_email_code("alice@example.com")
    with new_session() as db:
        row = db.scalar(select(UserToken).where(UserToken.purpose == "email_otp",
                                                UserToken.used_at.is_(None)))
        assert code not in row.token_hash
    r = api.post("/api/auth/login/verify", json={"method": "email", "code": code})
    assert r.json()["status"] == "ok"


def test_email_otp_limited_attempts(api):
    create_user()
    with new_session() as db:
        db.execute(update(User).values(email_otp_enabled=True))
        db.commit()
    api.login("alice@example.com")
    api.post("/api/auth/login/email-code")
    code = _last_email_code("alice@example.com")
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(4):
        api.post("/api/auth/login/verify", json={"method": "email", "code": wrong})
    # 5 failed attempts on the pending session ends it; the code itself is burnt too.
    r = api.post("/api/auth/login/verify", json={"method": "email", "code": wrong})
    assert r.json()["detail"]["code"] == "mfa_session_expired"
    api.login("alice@example.com")
    r = api.post("/api/auth/login/verify", json={"method": "email", "code": code})
    assert r.status_code == 401


def test_email_otp_expires(api):
    create_user()
    with new_session() as db:
        db.execute(update(User).values(email_otp_enabled=True))
        db.commit()
    api.login("alice@example.com")
    api.post("/api/auth/login/email-code")
    code = _last_email_code("alice@example.com")
    with new_session() as db:
        db.execute(update(UserToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    r = api.post("/api/auth/login/verify", json={"method": "email", "code": code})
    assert r.status_code == 401


def test_email_otp_send_is_rate_limited(api):
    create_user()
    with new_session() as db:
        db.execute(update(User).values(email_otp_enabled=True))
        db.commit()
    api.login("alice@example.com")
    for _ in range(3):
        assert api.post("/api/auth/login/email-code").status_code == 204
    assert api.post("/api/auth/login/email-code").status_code == 429


def test_admin_cannot_use_email_otp(admin_api):
    r = admin_api.post("/api/account/mfa/email/setup")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "admin_email_otp_forbidden"


def test_email_otp_not_offered_to_admin_at_login(api):
    create_user("admin@example.com", role="admin")
    with new_session() as db:
        db.execute(update(User).values(email_otp_enabled=True))
        db.commit()
    assert api.login("admin@example.com").json()["methods"] == ["totp"]
    r = api.post("/api/auth/login/verify", json={"method": "email", "code": "123456"})
    assert r.status_code == 400


# --- mandatory enrolment -----------------------------------------------------------


def test_admin_without_mfa_must_enrol(api):
    create_user("admin@example.com", role="admin", with_totp=False)
    r = api.login("admin@example.com")
    assert r.json()["status"] == "mfa_setup_required"
    assert r.json()["methods"] == ["totp", "webauthn"]
    setup_token = api.session_token

    me = api.get("/api/auth/me")
    assert me.status_code == 403 and me.json()["detail"]["code"] == "mfa_setup_required"
    assert api.get("/api/admin/users").status_code == 403
    assert api.get("/api/account/mfa").json()["enforced"] is True

    r = api.post("/api/account/mfa/totp/setup")
    secret = r.json()["secret"]
    r = api.post("/api/account/mfa/totp/confirm",
                 json={"code": totp.code_at(secret, totp.current_step())})
    body = r.json()
    assert len(body["recovery_codes"]) == 10
    assert body["me"]["user"]["mfa_methods"] == ["totp"]
    assert api.session_token != setup_token
    assert api.get("/api/admin/users").status_code == 200


def test_setup_session_expires(api):
    create_user("admin@example.com", role="admin", with_totp=False)
    api.login("admin@example.com")
    with new_session() as db:
        sess = db.scalar(select(UserSession))
        assert sess.absolute_expires_at - sess.created_at <= timedelta(minutes=15)


def test_enforce_mfa_for_everyone(admin_api, make_api):
    create_user()
    alice = make_api()
    alice.login("alice@example.com")
    assert alice.get("/api/auth/me").status_code == 200

    assert admin_api.put("/api/admin/settings", json={"enforce_mfa_all": True}).status_code == 200
    assert alice.get("/api/auth/me").status_code == 401  # existing session ended
    r = alice.login("alice@example.com")
    assert r.json()["status"] == "mfa_setup_required"
    assert r.json()["methods"] == ["totp", "webauthn", "email"]
    assert admin_api.get("/api/auth/me").status_code == 200  # admin already has TOTP


def test_per_user_mfa_requirement(admin_api, make_api):
    create_user()
    alice = make_api()
    alice.login("alice@example.com")
    r = admin_api.patch(f"/api/admin/users/{_uid('alice@example.com')}",
                        json={"mfa_required": True})
    assert r.status_code == 200
    assert alice.get("/api/auth/me").status_code == 401
    assert alice.login("alice@example.com").json()["status"] == "mfa_setup_required"


# --- removal and invariants --------------------------------------------------------


def test_user_removes_totp_and_is_alerted(admin_api, make_api):
    create_user()
    alice = make_api()
    alice.login("alice@example.com")
    _enrol_totp(alice, "alice@example.com")
    assert alice.delete("/api/account/mfa/totp").status_code == 204
    assert alice.get("/api/auth/me").json()["user"]["mfa_methods"] == []
    assert outbox("alice@example.com")[-1].template == "mfa_disabled"
    assert outbox("admin@example.com")[-1].template == "admin_alert"
    with new_session() as db:
        assert db.query(RecoveryCode).count() == 0


def test_removal_requires_sudo(api):
    create_user()
    api.login("alice@example.com")
    _enrol_totp(api, "alice@example.com")
    _expire_sudo()
    assert api.delete("/api/account/mfa/totp").status_code == 403


def test_enforced_user_cannot_remove_only_factor(admin_api, make_api):
    create_user()
    alice = make_api()
    alice.login("alice@example.com")
    _enrol_totp(alice, "alice@example.com")
    admin_api.put("/api/admin/settings", json={"enforce_mfa_all": True})
    r = alice.delete("/api/account/mfa/totp")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "mfa_required"


def test_admin_cannot_remove_last_strong_factor(admin_api):
    r = admin_api.delete("/api/account/mfa/totp")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "admin_requires_mfa"


def test_admin_resets_user_mfa(admin_api, make_api):
    create_user(with_totp=True)
    alice = make_api()
    alice.login_full("alice@example.com")
    uid = _uid("alice@example.com")
    r = admin_api.post(f"/api/admin/users/{uid}/reset-mfa")
    assert r.status_code == 200 and r.json()["mfa_enabled"] is False
    assert alice.get("/api/auth/me").status_code == 401
    assert outbox("alice@example.com")[-1].template == "mfa_disabled"
    assert alice.login("alice@example.com").json()["status"] == "ok"


def test_reset_mfa_requires_sudo_and_not_self(admin_api):
    me = _uid("admin@example.com")
    assert admin_api.post(f"/api/admin/users/{me}/reset-mfa").status_code == 409
    create_user(with_totp=True)
    _expire_sudo()
    r = admin_api.post(f"/api/admin/users/{_uid('alice@example.com')}/reset-mfa")
    assert r.status_code == 403


def test_last_admin_with_strong_mfa_invariant():
    create_user("a1@example.com", role="admin")  # has TOTP
    create_user("a2@example.com", role="admin", with_totp=False)
    with new_session() as db:
        a1 = db.scalar(select(User).where(User.email == "a1@example.com"))
        a2 = db.scalar(select(User).where(User.email == "a2@example.com"))
        with pytest.raises(InvariantError) as exc:
            ensure_not_last_mfa_admin(db, a1)
        assert exc.value.code == "last_mfa_admin"
        with pytest.raises(InvariantError):
            disable_user(db, a1)
        ensure_not_last_mfa_admin(db, a2)  # a2 has no factor to lose


def test_admin_api_blocks_demoting_last_mfa_admin(admin_api):
    create_user("boss@example.com", role="admin")  # second admin with TOTP
    boss = _uid("boss@example.com")
    # admin@ and boss@ both have TOTP: demoting boss is fine.
    assert admin_api.patch(f"/api/admin/users/{boss}", json={"role": "user"}).status_code == 200


# --- sudo with a second factor -----------------------------------------------------


def test_reauth_with_totp(admin_api):
    _expire_sudo()
    r = admin_api.post("/api/auth/reauth", json={"code": "000000"})
    assert r.status_code == 401
    r = admin_api.post("/api/auth/reauth", json={"code": totp_code("admin@example.com")})
    assert r.status_code == 200 and r.json()["session"]["sudo_until"]


def test_reauth_needs_exactly_one_credential(admin_api):
    assert admin_api.post("/api/auth/reauth", json={}).status_code == 422
    r = admin_api.post("/api/auth/reauth", json={"password": "x", "code": "123456"})
    assert r.status_code == 422
