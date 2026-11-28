import pytest
from sqlalchemy import select

from app.db import new_session
from app.models import AuditLog, EmailOutbox, ShareLink, User, WebhookOutbox
from tests.conftest import create_user, outbox

BASH = "#!/bin/sh\necho v1\n"


def _uid(email):
    with new_session() as db:
        return str(db.scalar(select(User.id).where(User.email == email)))


@pytest.fixture
def alice(api):
    create_user()
    api.login("alice@example.com")
    return api


@pytest.fixture
def bob(make_api):
    create_user("bob@example.com")
    b = make_api()
    b.login("bob@example.com")
    return b


@pytest.fixture
def carol(make_api):
    create_user("carol@example.com")
    c = make_api()
    c.login("carol@example.com")
    return c


@pytest.fixture
def admin(make_api):
    create_user("admin@example.com", role="admin")
    a = make_api()
    assert a.login_full("admin@example.com").json()["status"] == "ok"
    return a


def _script(api, **kw):
    r = api.post("/api/scripts", json={"name": "Hello", "language": "bash", "content": BASH} | kw)
    assert r.status_code == 201, r.text
    return r.json()


def _share(owner, s, email, permission):
    return owner.put(f"/api/scripts/{s['id']}/shares",
                     json={"user_id": _uid(email), "permission": permission})


# --- user shares -------------------------------------------------------------------


def test_view_share(alice, bob):
    s = _script(alice)
    assert bob.get(f"/api/scripts/{s['id']}").status_code == 404
    assert _share(alice, s, "bob@example.com", "view").status_code == 200
    r = bob.get(f"/api/scripts/{s['id']}").json()
    assert r["access"] == "view" and r["can_edit"] is False and r["can_manage"] is False
    assert bob.get(f"/api/scripts/{s['id']}/versions").status_code == 200
    assert bob.patch(f"/api/scripts/{s['id']}", json={"name": "x"}).status_code == 403
    assert bob.get("/api/scripts", params={"scope": "shared"}).json()["total"] == 1
    assert bob.get("/api/scripts", params={"scope": "mine"}).json()["total"] == 0


def test_edit_share_limits(alice, bob):
    s = _script(alice)
    _share(alice, s, "bob@example.com", "edit")
    r = bob.patch(f"/api/scripts/{s['id']}", json={"content": "echo bob\n", "base_version": 1})
    assert r.status_code == 200 and r.json()["current_version"] == 2
    assert r.json()["head"]["author"]["email"] == "bob@example.com"
    # Editors cannot rename the slug, delete, transfer, reshare or publish.
    assert bob.patch(f"/api/scripts/{s['id']}", json={"slug": "bobs"}).status_code == 403
    assert bob.delete(f"/api/scripts/{s['id']}").status_code == 403
    assert bob.post(f"/api/scripts/{s['id']}/transfer",
                    json={"new_owner_id": _uid("bob@example.com")}).status_code == 403
    assert _share(bob, s, "bob@example.com", "view").status_code == 403
    assert bob.post(f"/api/scripts/{s['id']}/publish").status_code == 403
    assert bob.post(f"/api/scripts/{s['id']}/links", json={}).status_code == 403


def test_unshare_and_change_permission(alice, bob):
    s = _script(alice)
    _share(alice, s, "bob@example.com", "view")
    r = _share(alice, s, "bob@example.com", "edit")
    assert r.json()["permission"] == "edit"
    shares = alice.get(f"/api/scripts/{s['id']}/shares").json()
    assert [x["user"]["email"] for x in shares] == ["bob@example.com"]
    assert alice.delete(f"/api/scripts/{s['id']}/shares/{_uid('bob@example.com')}").status_code \
        == 204
    assert bob.get(f"/api/scripts/{s['id']}").status_code == 404
    with new_session() as db:
        actions = db.scalars(select(AuditLog.action).where(
            AuditLog.action.like("script.%share%"))).all()
    assert actions == ["script.shared", "script.share_changed", "script.unshared"]


def test_invalid_share_targets(alice):
    s = _script(alice)
    create_user("off@example.com", status="disabled")
    assert _share(alice, s, "alice@example.com", "view").json()["detail"]["code"] \
        == "cannot_share_with_owner"
    assert _share(alice, s, "off@example.com", "view").json()["detail"]["code"] \
        == "invalid_share_target"


# --- share links -------------------------------------------------------------------


def test_share_link_lifecycle(alice, make_api):
    s = _script(alice)
    r = alice.post(f"/api/scripts/{s['id']}/links", json={"label": "for vendor"})
    assert r.status_code == 201
    link = r.json()
    assert len(link["token"]) >= 43  # 32 bytes, base64url
    assert link["web_url"] == f"https://testserver/l/{s['slug']}#t={link['token']}"
    days = (__import__("datetime").datetime.fromisoformat(link["expires_at"])
            - __import__("datetime").datetime.fromisoformat(link["created_at"])).days
    assert days in (6, 7)  # default 7 days
    listed = alice.get(f"/api/scripts/{s['id']}/links").json()
    assert "token" not in listed[0]

    anon = make_api()
    view = anon.post("/api/shared", json={"slug": s["slug"], "token": link["token"]})
    assert view.status_code == 200 and view.json()["version"]["content"] == BASH
    assert anon.post("/api/shared", json={"slug": s["slug"], "token": "x" * 43}).status_code \
        == 404
    alice.delete(f"/api/scripts/{s['id']}/links/{link['id']}")
    assert anon.post("/api/shared", json={"slug": s["slug"],
                                          "token": link["token"]}).status_code == 404
    with new_session() as db:
        assert db.scalar(select(ShareLink.access_count)) == 1


def test_share_link_expiry_limits(alice):
    s = _script(alice)
    r = alice.post(f"/api/scripts/{s['id']}/links", json={"days": 91})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "invalid_expiry"
    assert alice.post(f"/api/scripts/{s['id']}/links", json={"days": 90}).status_code == 201


# --- public approval ---------------------------------------------------------------


def test_publish_workflow(alice, admin, carol, make_api):
    s = _script(alice, description="Hi", tags=["ops"])
    r = alice.post(f"/api/scripts/{s['id']}/publish")
    assert r.status_code == 200 and r.json()["kind"] == "publish"
    assert alice.get(f"/api/scripts/{s['id']}").json()["pending_approval"]["version"] == 1
    # Admins are told (email + webhook if configured).
    assert any(m.template == "admin_alert" for m in outbox("admin@example.com"))
    assert carol.get(f"/api/scripts/{s['id']}").status_code == 404  # not public yet

    req = admin.get("/api/admin/approvals").json()[0]
    assert req["sha256"] == s["head"]["sha256"]
    r = admin.post(f"/api/admin/approvals/{req['id']}/approve")
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert outbox("alice@example.com")[-1].template == "approval_decided"

    # Other signed-in users see the approved version only, no history.
    view = carol.get(f"/api/scripts/{s['id']}").json()
    assert view["access"] == "public" and view["head"]["version"] == 1
    assert carol.get(f"/api/scripts/{s['id']}/versions").status_code == 404
    anon = make_api()
    listing = anon.get("/api/public/scripts").json()
    assert [x["slug"] for x in listing["items"]] == [s["slug"]]
    detail = anon.get(f"/api/public/scripts/{s['slug']}").json()
    assert detail["pinned_url"] == f"https://raw.testserver/r/{s['slug']}@1"
    assert detail["version"]["author"] is None  # no internal identities leaked


def test_edit_of_public_script_needs_new_approval(alice, admin, carol, make_api):
    s = _script(alice)
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    admin.post(f"/api/admin/approvals/{req['id']}/approve")
    alice.patch(f"/api/scripts/{s['id']}", json={"content": "echo v2\n", "base_version": 1})
    view = carol.get(f"/api/scripts/{s['id']}").json()
    assert view["head"]["version"] == 1 and view["current_version"] == 1
    anon = make_api()
    assert anon.get(f"/api/public/scripts/{s['slug']}").json()["version"]["version"] == 1
    pending = admin.get("/api/admin/approvals").json()
    assert pending[0]["kind"] == "update" and pending[0]["version"] == 2
    r = admin.post(f"/api/admin/approvals/{pending[0]['id']}/reject",
                   json={"note": "please explain the change"})
    assert r.json()["status"] == "rejected"
    mail = outbox("alice@example.com")[-1]
    assert mail.template == "approval_decided" and "please explain" in mail.body_text
    assert anon.get(f"/api/public/scripts/{s['slug']}").json()["version"]["version"] == 1


def test_self_approval_forbidden(admin, make_api, settings_override):
    s = _script(admin)
    req = admin.post(f"/api/scripts/{s['id']}/publish").json()
    r = admin.post(f"/api/admin/approvals/{req['id']}/approve")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "self_approval_forbidden"
    settings_override(allow_self_approval="true")
    assert admin.post(f"/api/admin/approvals/{req['id']}/approve").status_code == 200


def test_author_of_version_cannot_approve_it(alice, admin, make_api):
    """An admin who edited (authored) the version may not approve it either."""
    create_user("boss@example.com", role="admin")
    s = _script(alice)
    _share(alice, s, "admin@example.com", "edit")
    admin.patch(f"/api/scripts/{s['id']}", json={"content": "echo admin\n", "base_version": 1})
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    r = admin.post(f"/api/admin/approvals/{req['id']}/approve")
    assert r.json()["detail"]["code"] == "self_approval_forbidden"


def test_secrets_block_publishing(alice):
    s = _script(alice, content='#!/bin/sh\nTOKEN="ghp_' + "a1" * 18 + '"\n')
    r = alice.post(f"/api/scripts/{s['id']}/publish")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "secrets_in_public_script"


def test_secrets_blocked_on_public_script_edit(alice, admin):
    s = _script(alice)
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    admin.post(f"/api/admin/approvals/{req['id']}/approve")
    r = alice.patch(f"/api/scripts/{s['id']}",
                    json={"content": 'PASSWORD="hunter2hunter2"\n', "base_version": 1})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "secrets_in_public_script"


def test_public_disabled(alice, admin, make_api):
    s = _script(alice)
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    admin.post(f"/api/admin/approvals/{req['id']}/approve")
    admin.put("/api/admin/settings", json={"public_scripts_enabled": False})
    anon = make_api()
    assert anon.get("/api/public/scripts").status_code == 404
    other = _script(alice, name="Other")
    r = alice.post(f"/api/scripts/{other['id']}/publish")
    assert r.json()["detail"]["code"] == "public_disabled"
    assert anon.get("/api/config").json()["public_scripts_enabled"] is False


def test_unpublish_and_cancel(alice, admin, make_api):
    s = _script(alice)
    alice.post(f"/api/scripts/{s['id']}/publish")
    assert alice.post(f"/api/scripts/{s['id']}/approval/cancel").status_code == 204
    assert admin.get("/api/admin/approvals").json() == []
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    admin.post(f"/api/admin/approvals/{req['id']}/approve")
    assert alice.post(f"/api/scripts/{s['id']}/unpublish").status_code == 204
    assert make_api().get(f"/api/public/scripts/{s['slug']}").status_code == 404


def test_approval_needs_sudo(alice, admin):
    from datetime import timedelta

    from sqlalchemy import update

    from app.models import UserSession
    from app.models.base import utcnow

    s = _script(alice)
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    with new_session() as db:
        db.execute(update(UserSession).values(sudo_until=utcnow() - timedelta(seconds=1)))
        db.commit()
    r = admin.post(f"/api/admin/approvals/{req['id']}/approve")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "sudo_required"


def test_public_search_does_not_expose_unapproved_content(alice, admin, make_api):
    s = _script(alice, name="Disk report")
    req = alice.post(f"/api/scripts/{s['id']}/publish").json()
    admin.post(f"/api/admin/approvals/{req['id']}/approve")
    alice.patch(f"/api/scripts/{s['id']}",
                json={"content": "echo secretinternalhostname\n", "base_version": 1})
    anon = make_api()
    assert anon.get("/api/public/scripts", params={"q": "secretinternalhostname"}).json()[
        "total"] == 0
    assert anon.get("/api/public/scripts", params={"q": "disk"}).json()["total"] == 1


def test_webhook_queued_for_admin_alerts(alice, admin, settings_override):
    settings_override(webhook_slack_url="https://hooks.slack.example/T/B/x",
                      webhook_telegram_bot_token="123:abc", webhook_telegram_chat_id="42")
    s = _script(alice)
    alice.post(f"/api/scripts/{s['id']}/publish")
    with new_session() as db:
        rows = db.scalars(select(WebhookOutbox)).all()
        emails = db.scalars(select(EmailOutbox.to_addr)).all()
    assert sorted(r.channel for r in rows) == ["slack", "telegram"]
    assert "awaiting public approval" in rows[0].text
    assert "hooks.slack" not in rows[0].text
    assert "admin@example.com" in emails
