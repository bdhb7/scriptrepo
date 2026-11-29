"""Optional admin-alert webhooks (Slack, Microsoft Teams, Telegram).

Messages are queued in webhook_outbox in the caller's transaction and delivered by the
worker. Webhook URLs and bot tokens are secrets: they only come from the environment and
are never written to the database or to logs.
"""

import json
import logging
import urllib.request
import uuid

from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import WebhookOutbox
from app.models.base import utcnow

log = logging.getLogger(__name__)

MAX_TEXT = 3500  # Telegram caps messages at 4096 chars


def channels() -> list[str]:
    s = get_settings()
    out = []
    if s.webhook_slack_url.get_secret_value():
        out.append("slack")
    if s.webhook_teams_url.get_secret_value():
        out.append("teams")
    if s.webhook_telegram_bot_token.get_secret_value() and s.webhook_telegram_chat_id:
        out.append("telegram")
    return out


def enqueue(db: Session, text: str) -> None:
    # Core insert without RETURNING: also usable by the raw endpoint's INSERT-only role.
    now = utcnow()
    for channel in channels():
        db.execute(insert(WebhookOutbox).values(
            id=uuid.uuid4(), channel=channel, text=text[:MAX_TEXT], status="pending",
            attempts=0, next_attempt_at=now, created_at=now,
        ))


def _request(channel: str, text: str) -> urllib.request.Request:
    s = get_settings()
    if channel == "telegram":
        url = (f"https://api.telegram.org/bot{s.webhook_telegram_bot_token.get_secret_value()}"
               "/sendMessage")
        payload = {"chat_id": s.webhook_telegram_chat_id, "text": text,
                   "disable_web_page_preview": True}
    else:
        secret = s.webhook_slack_url if channel == "slack" else s.webhook_teams_url
        url = secret.get_secret_value()
        payload = {"text": text}
    if not url.startswith("https://"):
        raise ValueError("webhook URL must use https")
    return urllib.request.Request(  # noqa: S310 - https enforced above
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "ScriptRepo"},
    )


def send(channel: str, text: str) -> None:
    """Raises on failure. Error messages never include the URL."""
    req = _request(channel, text)
    timeout = get_settings().webhook_timeout_seconds
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
        if resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")
