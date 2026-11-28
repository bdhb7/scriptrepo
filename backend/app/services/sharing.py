"""Per-user shares and share links."""

import uuid
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Script, ScriptShare, ShareLink, User
from app.models.base import utcnow
from app.security.tokens import hash_token, new_token
from app.services.users import InvariantError

# --- user shares -------------------------------------------------------------------


def list_shares(db: Session, script: Script) -> list[ScriptShare]:
    return list(db.scalars(
        select(ScriptShare).where(ScriptShare.script_id == script.id)
        .order_by(ScriptShare.created_at)
    ))


def set_share(
    db: Session, actor: User, script: Script, user: User, permission: str
) -> tuple[ScriptShare, bool]:
    """Create or change a share. Returns (share, created)."""
    if user.status != "active":
        raise InvariantError("invalid_share_target")
    if user.id == script.owner_id:
        raise InvariantError("cannot_share_with_owner")
    share = db.scalar(select(ScriptShare).where(
        ScriptShare.script_id == script.id, ScriptShare.user_id == user.id
    ))
    if share is not None:
        share.permission = permission
        return share, False
    share = ScriptShare(script_id=script.id, user_id=user.id, permission=permission,
                        created_by=actor.id)
    db.add(share)
    db.flush()
    return share, True


# --- share links -------------------------------------------------------------------


def create_link(
    db: Session, actor: User, script: Script, *, label: str, days: int | None
) -> tuple[ShareLink, str]:
    """Returns (link, raw token). The token is shown once; only its hash is stored."""
    s = get_settings()
    days = days or s.share_link_default_days
    if not 1 <= days <= s.share_link_max_days:
        raise InvariantError("invalid_expiry")
    token = new_token(32)  # 256 bits
    link = ShareLink(
        script_id=script.id, token_hash=hash_token(token), label=label,
        expires_at=utcnow() + timedelta(days=days), created_by=actor.id,
    )
    db.add(link)
    db.flush()
    return link, token


def list_links(db: Session, script: Script) -> list[ShareLink]:
    return list(db.scalars(
        select(ShareLink).where(ShareLink.script_id == script.id)
        .order_by(ShareLink.created_at.desc())
    ))


def revoke_link(db: Session, script: Script, link_id: uuid.UUID) -> ShareLink | None:
    link = db.get(ShareLink, link_id)
    if link is None or link.script_id != script.id:
        return None
    if link.revoked_at is None:
        link.revoked_at = utcnow()
    return link


def find_link(db: Session, script_id: uuid.UUID, token: str) -> ShareLink | None:
    """A live link for this script, or None (unknown, other script, revoked, expired)."""
    if not token or len(token) > 128:
        return None
    link = db.scalar(select(ShareLink).where(ShareLink.token_hash == hash_token(token)))
    if (
        link is None
        or link.script_id != script_id
        or link.revoked_at is not None
        or link.expires_at <= utcnow()
    ):
        return None
    return link


def count_access(db: Session, link_id: uuid.UUID) -> None:
    db.execute(
        update(ShareLink).where(ShareLink.id == link_id)
        .values(access_count=ShareLink.access_count + 1, last_access_at=utcnow())
    )
