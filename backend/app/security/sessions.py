"""Server-side sessions. The cookie carries a random token; the DB stores its sha256."""

import uuid
from datetime import datetime, timedelta

from fastapi import Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import User, UserSession
from app.models.base import utcnow
from app.security.client_ip import client_ip
from app.security.tokens import hash_token, new_token

_TOUCH_INTERVAL = timedelta(seconds=60)


def create_session(
    db: Session, user: User, request: Request, *, state: str = "active", sudo: bool = True
) -> tuple[str, UserSession]:
    s = get_settings()
    now = utcnow()
    token = new_token(32)
    # Half-authenticated sessions only live long enough to finish the second factor.
    lifetime = {
        "pending_mfa": timedelta(minutes=s.mfa_pending_minutes),
        "mfa_setup": timedelta(minutes=s.mfa_setup_minutes),
    }.get(state, timedelta(hours=s.session_absolute_hours))
    sess = UserSession(
        token_hash=hash_token(token),
        user_id=user.id,
        state=state,
        created_at=now,
        last_seen_at=now,
        absolute_expires_at=now + lifetime,
        # A fresh full login counts as recent authentication.
        sudo_until=now + timedelta(minutes=s.sudo_minutes) if sudo and state == "active" else None,
        ip=client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:400],
    )
    db.add(sess)
    db.flush()
    return token, sess


def set_session_cookie(response: Response, token: str) -> None:
    s = get_settings()
    response.set_cookie(
        s.session_cookie_name,
        token,
        max_age=s.session_absolute_hours * 3600,
        path="/",
        secure=s.cookie_secure,
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(
        s.session_cookie_name, path="/", secure=s.cookie_secure, httponly=True, samesite="lax"
    )


def session_token_from(request: Request) -> str | None:
    return request.cookies.get(get_settings().session_cookie_name)


def _expiry_reason(sess: UserSession, now: datetime) -> str | None:
    s = get_settings()
    if sess.revoked_at is not None:
        return "revoked"
    if now >= sess.absolute_expires_at:
        return "absolute_timeout"
    if now - sess.last_seen_at >= timedelta(minutes=s.session_idle_minutes):
        return "idle_timeout"
    if sess.user.status != "active":
        return "user_inactive"
    return None


def load_session(db: Session, request: Request) -> UserSession | None:
    token = session_token_from(request)
    if not token or len(token) > 128:
        return None
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if sess is None:
        return None
    now = utcnow()
    reason = _expiry_reason(sess, now)
    if reason is not None:
        if sess.revoked_at is None:
            sess.revoked_at = now
            sess.revoke_reason = reason
            db.commit()
        return None
    if now - sess.last_seen_at >= _TOUCH_INTERVAL:
        sess.last_seen_at = now
        db.commit()
    return sess


def revoke_session(db: Session, sess: UserSession, reason: str) -> None:
    if sess.revoked_at is None:
        sess.revoked_at = utcnow()
        sess.revoke_reason = reason


def revoke_user_sessions(
    db: Session, user_id: uuid.UUID, reason: str, *, except_id: uuid.UUID | None = None
) -> int:
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoke_reason=reason)
    )
    if except_id is not None:
        stmt = stmt.where(UserSession.id != except_id)
    return db.execute(stmt).rowcount


def grant_sudo(sess: UserSession) -> None:
    sess.sudo_until = utcnow() + timedelta(minutes=get_settings().sudo_minutes)


def has_sudo(sess: UserSession) -> bool:
    return sess.sudo_until is not None and sess.sudo_until > utcnow()
