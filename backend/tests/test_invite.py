from datetime import timedelta

from sqlalchemy import update

from app.db import new_session
from app.models import UserToken
from app.models.base import utcnow
from tests.conftest import PASSWORD, create_user, invite_token_for, outbox


def _invite(admin_api, email="bob@example.com", role="user"):
    return admin_api.post("/api/admin/users",
                          json={"email": email, "display_name": "Bob", "role": role})


def test_invite_flow(admin_api, make_api):
    r = _invite(admin_api)
    assert r.status_code == 201
    assert r.json()["status"] == "invited"

    mails = outbox("bob@example.com")
    assert len(mails) == 1
    assert "/invite#token=" in mails[0].body_text  # fragment: not sent to the server
    token = invite_token_for("bob@example.com")

    bob = make_api()
    r = bob.post("/api/auth/invite/check", json={"token": token})
    assert r.status_code == 200 and r.json()["email"] == "bob@example.com"

    r = bob.post("/api/auth/invite/accept", json={"token": token, "password": "too short"})
    assert r.status_code == 422
    assert "password_too_short" in r.json()["detail"]["errors"]

    assert bob.post("/api/auth/invite/accept",
                    json={"token": token, "password": PASSWORD}).status_code == 204
    assert bob.login("bob@example.com").status_code == 200

    # Single use.
    assert bob.post("/api/auth/invite/accept",
                    json={"token": token, "password": PASSWORD}).status_code == 400


def test_invite_token_stored_hashed(admin_api):
    _invite(admin_api)
    token = invite_token_for("bob@example.com")
    with new_session() as db:
        stored = db.query(UserToken.token_hash).scalar()
    assert stored != token and len(stored) == 64


def test_invite_expires_after_48h(admin_api):
    _invite(admin_api)
    token = invite_token_for("bob@example.com")
    with new_session() as db:
        exp = db.query(UserToken.expires_at).scalar()
        assert timedelta(hours=47) < exp - utcnow() <= timedelta(hours=48)
        db.execute(update(UserToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    r = admin_api.post("/api/auth/invite/accept", json={"token": token, "password": PASSWORD})
    assert r.status_code == 400


def test_resend_invalidates_previous_token(admin_api):
    user_id = _invite(admin_api).json()["id"]
    first = invite_token_for("bob@example.com")
    assert admin_api.post(f"/api/admin/users/{user_id}/resend-invite").status_code == 204
    second = invite_token_for("bob@example.com")
    assert first != second
    assert admin_api.post("/api/auth/invite/check", json={"token": first}).status_code == 400
    assert admin_api.post("/api/auth/invite/check", json={"token": second}).status_code == 200


def test_duplicate_email_rejected(admin_api):
    _invite(admin_api)
    assert _invite(admin_api, "BOB@example.com").status_code == 409


def test_internal_domains_allowed(admin_api):
    assert _invite(admin_api, "it.ops@corp.local").status_code == 201


def test_non_admin_cannot_invite(api):
    create_user()
    api.login("alice@example.com")
    assert _invite(api).status_code == 403


def test_invited_admin_requires_mfa(admin_api):
    r = _invite(admin_api, "boss@example.com", role="admin")
    assert r.json()["mfa_required"] is True


def test_bogus_token_rejected(api):
    assert api.post("/api/auth/invite/check", json={"token": "x" * 43}).status_code == 400
