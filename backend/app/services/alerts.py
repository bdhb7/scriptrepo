"""Security notification emails for users and admins (queued in the same transaction)."""

import uuid
from datetime import UTC

from fastapi import Request
from sqlalchemy import insert as sa_insert
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.email.sender import enqueue
from app.email.templates import render
from app.models import EmailOutbox, KnownDevice, User
from app.models.base import utcnow
from app.security.client_ip import client_ip
from app.security.crypto import keyed_hash
from app.services import webhooks

ADMIN_EVENTS = {
    "admin_created": {"vi": "tạo quản trị viên mới", "en": "new administrator"},
    "mfa_disabled": {"vi": "2FA bị tắt", "en": "2FA removed"},
    "login_lockout": {"vi": "đăng nhập sai nhiều lần", "en": "repeated login failures"},
    "emergency_lock": {"vi": "tài khoản bị khóa khẩn cấp", "en": "emergency account lock"},
    "approval_needed": {"vi": "script chờ duyệt công khai",
                        "en": "script awaiting public approval"},
    "public_changed": {"vi": "script công khai thay đổi", "en": "public script changed"},
    "raw_anomaly": {"vi": "truy cập raw bất thường", "en": "anomalous raw endpoint access"},
    "user_registered": {"vi": "người dùng tự đăng ký", "en": "new self-registered user"},
}


def now_text() -> str:
    return utcnow().astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _request_ctx(request: Request | None) -> dict[str, str]:
    if request is None:
        return {"ip": "-", "user_agent": "-"}
    return {
        "ip": client_ip(request),
        "user_agent": (request.headers.get("user-agent") or "-")[:200],
    }


def enqueue_to(
    db: Session, address: str, user: User, template: str, request: Request | None = None,
    **ctx: object,
) -> None:
    """Email `user` at a specific address (e.g. the previous one after an email change)."""
    enqueue(
        db, address, template, user.locale,
        name=user.display_name, time=now_text(), **_request_ctx(request), **ctx,
    )


def notify_user(
    db: Session, user: User, template: str, request: Request | None = None, **ctx: object
) -> None:
    enqueue_to(db, user.email, user, template, request, **ctx)


def notify_admins(
    db: Session, event: str, details: str, *, exclude: User | None = None
) -> None:
    """Email every active admin (in their language) and post to configured webhooks.

    Selects only the columns it needs, and inserts without RETURNING, so the raw
    endpoint's least-privilege role can raise alerts too."""
    admins = db.execute(
        select(User.id, User.email, User.locale)
        .where(User.role == "admin", User.status == "active")
    ).all()
    for admin_id, email, locale in admins:
        if exclude is not None and admin_id == exclude.id:
            continue
        label = ADMIN_EVENTS[event].get(locale) or ADMIN_EVENTS[event]["vi"]
        subject, body = render("admin_alert", locale, event=label, time=now_text(),
                               details=details)
        db.execute(sa_insert(EmailOutbox).values(
            id=uuid.uuid4(), to_addr=email, subject=subject, body_text=body,
            template="admin_alert", status="pending", attempts=0,
            next_attempt_at=utcnow(), created_at=utcnow(), extra={},
        ))
    webhooks.enqueue(db, f"[ScriptRepo] {ADMIN_EVENTS[event]['en']}\n{details}")


def record_device(db: Session, user: User, request: Request) -> bool:
    """Remember (ip, user agent) for this user. Returns True when it is new *and* the user
    has signed in before, i.e. when a "new sign-in" alert is warranted."""
    ctx = _request_ctx(request)
    fp = keyed_hash(f"{ctx['ip']}|{ctx['user_agent']}", purpose="device")
    now = utcnow()
    has_history = db.scalar(select(KnownDevice.id).where(KnownDevice.user_id == user.id).limit(1))
    first_seen = db.scalar(
        insert(KnownDevice)
        .values(id=uuid.uuid4(), user_id=user.id, fingerprint=fp, first_seen_at=now,
                last_seen_at=now)
        .on_conflict_do_update(
            index_elements=["user_id", "fingerprint"], set_={"last_seen_at": now}
        )
        .returning(KnownDevice.first_seen_at)
    )
    return has_history is not None and first_seen == now
