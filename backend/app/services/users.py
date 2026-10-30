"""User lifecycle: invites, activation, role/state changes and invariants."""

import uuid
from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.email.sender import enqueue
from app.models import User, UserToken
from app.models.base import utcnow
from app.security.sessions import revoke_user_sessions
from app.security.tokens import hash_token, new_token


class InvariantError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def active_admin_count(db: Session, *, excluding: uuid.UUID | None = None) -> int:
    stmt = select(func.count()).select_from(User).where(
        User.role == "admin", User.status == "active"
    )
    if excluding is not None:
        stmt = stmt.where(User.id != excluding)
    return db.scalar(stmt) or 0


def ensure_not_last_admin(db: Session, user: User) -> None:
    """Raise if removing admin rights from `user` would leave no active admin."""
    if user.is_admin and user.status == "active" and active_admin_count(db, excluding=user.id) == 0:
        raise InvariantError("last_admin")


def invalidate_tokens(db: Session, user_id: uuid.UUID, purpose: str) -> None:
    db.execute(
        update(UserToken)
        .where(
            UserToken.user_id == user_id,
            UserToken.purpose == purpose,
            UserToken.used_at.is_(None),
        )
        .values(used_at=utcnow())
    )


def issue_token(
    db: Session, user: User, purpose: str, ttl: timedelta, payload: dict | None = None
) -> str:
    token = new_token(32)
    db.add(
        UserToken(
            user_id=user.id,
            purpose=purpose,
            token_hash=hash_token(token),
            payload=payload or {},
            expires_at=utcnow() + ttl,
        )
    )
    db.flush()
    return token


def find_valid_token(db: Session, token: str, purpose: str) -> UserToken | None:
    if not token or len(token) > 128:
        return None
    row = db.scalar(
        select(UserToken).where(
            UserToken.token_hash == hash_token(token), UserToken.purpose == purpose
        )
    )
    if row is None or row.used_at is not None or row.expires_at <= utcnow():
        return None
    return row


def send_invite(db: Session, user: User) -> None:
    s = get_settings()
    invalidate_tokens(db, user.id, "invite")
    token = issue_token(db, user, "invite", timedelta(hours=s.invite_ttl_hours))
    # Token in the URL fragment: never sent to the server, so never in proxy logs.
    link = f"{s.public_base_url}/invite#token={token}"
    enqueue(
        db, user.email, "invite", user.locale,
        name=user.display_name, email=user.email, link=link, hours=s.invite_ttl_hours,
    )


def create_invited_user(
    db: Session, email: str, display_name: str, role: str, locale: str = "vi"
) -> User:
    if db.scalar(select(User.id).where(User.email == email)):
        raise InvariantError("email_taken")
    user = User(
        email=email, display_name=display_name, role=role, status="invited", locale=locale,
        mfa_required=(role == "admin"),
    )
    db.add(user)
    db.flush()
    send_invite(db, user)
    return user


def disable_user(db: Session, user: User) -> None:
    ensure_not_last_admin(db, user)
    user.status = "disabled"
    revoke_user_sessions(db, user.id, "user_disabled")
    # API tokens are revoked here too once they exist (phase d).


def change_role(db: Session, user: User, role: str) -> None:
    if user.role == role:
        return
    if role != "admin":
        ensure_not_last_admin(db, user)
    user.role = role
    if role == "admin":
        user.mfa_required = True
    # Privilege change -> force new session IDs.
    revoke_user_sessions(db, user.id, "role_changed")
