"""Minimal user directory for signed-in users (ownership transfer, owner filter,
sharing in phase d). Exposes only id, name and email of active users."""

from fastapi import APIRouter, Query
from sqlalchemy import func, or_, select

from app.api.deps import DB, CurrentSession
from app.api.ratelimits import enforce
from app.models import User
from app.schemas import UserBriefOut

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("")
def directory(
    db: DB, sess: CurrentSession, q: str = Query(default="", max_length=100)
) -> list[UserBriefOut]:
    enforce(f"user-directory:{sess.user_id}", 120, 60)
    stmt = select(User).where(User.status == "active")
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(User.email.like(like), func.lower(User.display_name).like(like)))
    rows = db.scalars(stmt.order_by(User.display_name).limit(20))
    return [UserBriefOut.model_validate(u) for u in rows]
