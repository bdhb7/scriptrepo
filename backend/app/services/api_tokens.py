"""Personal API tokens: `sr_` prefix (easy to spot in leaks and by the secret scanner),
256 bits of entropy, stored as sha256, mandatory expiry, scoped."""

import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ApiToken, User
from app.models.base import utcnow
from app.security.tokens import hash_token, new_token
from app.services.users import InvariantError

PREFIX = "sr_"
DISPLAY_CHARS = 10  # "sr_" + 7 chars, enough to recognise a token, useless to an attacker


def create(
    db: Session, user: User, *, name: str, scopes: list[str], days: int
) -> tuple[ApiToken, str]:
    if not 1 <= days <= get_settings().api_token_max_days:
        raise InvariantError("invalid_expiry")
    token = PREFIX + new_token(32)
    row = ApiToken(
        user_id=user.id, name=name, prefix=token[:DISPLAY_CHARS], token_hash=hash_token(token),
        scopes=sorted(set(scopes)), expires_at=utcnow() + timedelta(days=days),
    )
    db.add(row)
    db.flush()
    return row, token


def list_for(db: Session, user: User) -> list[ApiToken]:
    return list(db.scalars(
        select(ApiToken).where(ApiToken.user_id == user.id).order_by(ApiToken.created_at.desc())
    ))


def revoke(db: Session, user: User, token_id: uuid.UUID) -> ApiToken | None:
    row = db.get(ApiToken, token_id)
    if row is None or row.user_id != user.id:
        return None
    if row.revoked_at is None:
        row.revoked_at = utcnow()
    return row


def authenticate(db: Session, token: str, ip: str) -> tuple[ApiToken, User] | None:
    """Live token of an active user, or None. Records last use."""
    if not token.startswith(PREFIX) or len(token) > 128:
        return None
    row = db.scalar(select(ApiToken).where(ApiToken.token_hash == hash_token(token)))
    if row is None or row.revoked_at is not None or row.expires_at <= utcnow():
        return None
    user = db.get(User, row.user_id)
    if user is None or user.status != "active":
        return None
    row.last_used_at = utcnow()
    row.last_used_ip = ip
    return row, user
