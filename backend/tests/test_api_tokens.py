import json
from datetime import timedelta
from urllib.error import HTTPError

import pytest
from sqlalchemy import select, update

from app import worker
from app.db import new_session
from app.models import ApiToken, AuditLog, Script, ScriptVersion, UserSession, WebhookOutbox
from app.models.base import utcnow
from app.services import scripts as script_svc
from app.services import webhooks
from tests.conftest import create_user, make_token, outbox


@pytest.fixture
def alice(api):
    create_user()
    api.login("alice@example.com")
    return api


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_create_token_shown_once_and_hashed(alice):
    r = alice.post("/api/account/tokens",
                   json={"name": "laptop", "scopes": ["scripts:read"], "days": 30})
    assert r.status_code == 201
    body = r.json()
    token = body["token"]
    assert token.startswith("sr_") and len(token) >= 46
    assert body["prefix"] == token[:10]
    listed = alice.get("/api/account/tokens").json()
    assert "token" not in listed[0] and listed[0]["prefix"] == token[:10]
    with new_session() as db:
        assert db.scalar(select(ApiToken.token_hash)) != token
        meta = db.scalar(select(AuditLog.meta).where(AuditLog.action == "api_token.created"))
    assert token not in json.dumps(meta)
    mail = outbox("alice@example.com")[-1]
    assert mail.template == "api_token_created" and token not in mail.body_text


def test_token_creation_rules(alice):
    r = alice.post("/api/account/tokens", json={"name": "x", "scopes": ["scripts:read"],
                                                "days": 366})
    assert r.status_code == 422
    r = alice.post("/api/account/tokens", json={"name": "x", "scopes": ["admin"], "days": 1})
    assert r.status_code == 422
    with new_session() as db:
        db.execute(update(UserSession).values(sudo_until=utcnow() - timedelta(seconds=1)))
        db.commit()
    r = alice.post("/api/account/tokens", json={"name": "x", "scopes": ["scripts:read"],
                                                "days": 1})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "sudo_required"


def test_bearer_api_access_with_scopes(alice, make_api):
    read = make_token(alice, ("scripts:read",))
    write = make_token(alice, ("scripts:read", "scripts:write"))
    cli = make_api()  # no cookies; no CSRF header needed for bearer
    body = {"name": "From CLI", "language": "bash", "content": "echo cli\n"}
    r = cli.client.post("/api/scripts", json=body, headers=_bearer(read))
    assert r.status_code == 403 and r.json()["detail"]["code"] == "insufficient_scope"
    r = cli.client.post("/api/scripts", json=body, headers=_bearer(write))
    assert r.status_code == 201
    sid = r.json()["id"]
    assert cli.client.get("/api/scripts", headers=_bearer(read)).json()["total"] == 1
    # Tokens never get sudo, and never reach account/admin endpoints.
    assert cli.client.delete(f"/api/scripts/{sid}", headers=_bearer(write)).status_code == 403
    assert cli.client.get("/api/account/tokens", headers=_bearer(write)).status_code == 401
    assert cli.client.get("/api/auth/me", headers=_bearer(write)).status_code == 401
    assert cli.client.post(f"/api/scripts/{sid}/publish", headers=_bearer(write)).status_code \
        == 401


def test_invalid_and_revoked_tokens(alice, make_api):
    token = make_token(alice)
    cli = make_api()
    assert cli.client.get("/api/scripts", headers=_bearer("sr_" + "x" * 43)).status_code == 401
    tid = alice.get("/api/account/tokens").json()[0]["id"]
    assert alice.delete(f"/api/account/tokens/{tid}").status_code == 204
    r = cli.client.get("/api/scripts", headers=_bearer(token))
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


def test_bearer_with_session_cookie_still_needs_csrf(alice):
    write = make_token(alice, ("scripts:read", "scripts:write"))
    r = alice.client.post("/api/scripts", headers=_bearer(write),
                          json={"name": "x", "language": "bash", "content": "echo"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_invalid"


def test_cannot_revoke_other_users_token(alice, make_api):
    create_user("bob@example.com")
    bob = make_api()
    bob.login("bob@example.com")
    make_token(bob)
    tid = bob.get("/api/account/tokens").json()[0]["id"]
    assert alice.delete(f"/api/account/tokens/{tid}").status_code == 404


# --- webhooks delivery -------------------------------------------------------------


class _Resp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_worker_delivers_webhooks(monkeypatch, settings_override):
    settings_override(webhook_teams_url="https://example.webhook.office.com/hook",
                      webhook_telegram_bot_token="123:SECRET", webhook_telegram_chat_id="42")
    sent = []
    monkeypatch.setattr(webhooks.urllib.request, "urlopen",
                        lambda req, timeout: sent.append(req) or _Resp())
    with new_session() as db:
        webhooks.enqueue(db, "hello")
        db.commit()
    assert worker.process_webhooks() == 2
    urls = sorted(r.full_url for r in sent)
    assert urls == ["https://api.telegram.org/bot123:SECRET/sendMessage",
                    "https://example.webhook.office.com/hook"]
    payloads = [json.loads(r.data) for r in sent]
    assert {"chat_id": "42", "text": "hello", "disable_web_page_preview": True} in payloads
    with new_session() as db:
        assert {r.status for r in db.scalars(select(WebhookOutbox))} == {"sent"}


def test_webhook_failure_does_not_store_url(monkeypatch, settings_override):
    settings_override(webhook_slack_url="https://hooks.slack.example/T/B/SECRETPART")

    def boom(req, timeout):
        raise HTTPError(req.full_url, 500, "boom https://hooks.slack.example/T/B/SECRETPART",
                        {}, None)

    monkeypatch.setattr(webhooks.urllib.request, "urlopen", boom)
    with new_session() as db:
        webhooks.enqueue(db, "x")
        db.commit()
    worker.process_webhooks()
    with new_session() as db:
        row = db.scalar(select(WebhookOutbox))
    assert row.status == "pending" and row.attempts == 1
    assert row.last_error == "HTTPError 500" and "SECRET" not in row.last_error


def test_webhooks_require_https(settings_override):
    settings_override(webhook_slack_url="http://insecure.example/hook")
    with pytest.raises(ValueError, match="https"):
        webhooks.send("slack", "x")


# --- version retention -------------------------------------------------------------


def test_prune_keeps_recent_approved_and_current(alice):
    r = alice.post("/api/scripts", json={"name": "r", "language": "bash", "content": "echo 1"})
    sid = r.json()["id"]
    for n in range(2, 7):
        alice.patch(f"/api/scripts/{sid}", json={"content": f"echo {n}", "base_version": n - 1})
    with new_session() as db:
        db.execute(update(ScriptVersion).where(ScriptVersion.version == 2)
                   .values(approved_at=utcnow()))
        db.commit()
        removed = script_svc.prune_versions(db, keep=2)
        db.commit()
        left = sorted(db.scalars(select(ScriptVersion.version)))
        current = db.get(Script, sid).current_version
    assert removed == 3 and left == [2, 5, 6] and current == 6
    assert alice.get(f"/api/scripts/{sid}/versions/1").status_code == 404
