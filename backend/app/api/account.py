"""Self-service for the signed-in user: profile, password, email, sessions."""

import uuid
from datetime import timedelta

from fastapi import APIRouter, Request
from sqlalchemy import select

from app.api import ratelimits
from app.api.auth import me_out
from app.api.deps import DB, CurrentSession, SudoSession
from app.api.errors import ApiError
from app.config import get_settings
from app.email.sender import enqueue
from app.models import User, UserSession
from app.models.base import utcnow
from app.schemas import (
    ApiTokenCreatedOut,
    ApiTokenIn,
    ApiTokenOut,
    ChangePasswordIn,
    EmailChangeIn,
    MeOut,
    ProfileIn,
    SessionOut,
)
from app.security.passwords import new_password_errors, set_password, verify_password
from app.security.sessions import grant_sudo, revoke_session, revoke_user_sessions
from app.services import alerts, api_tokens, audit
from app.services.users import InvariantError, invalidate_tokens, issue_token

router = APIRouter(prefix="/api/account", tags=["account"])


@router.patch("/profile")
def update_profile(body: ProfileIn, request: Request, db: DB, sess: CurrentSession) -> MeOut:
    user = sess.user
    changes = {k: v for k, v in body.model_dump(exclude_none=True).items()
               if getattr(user, k) != v}
    for key, value in changes.items():
        setattr(user, key, value)
    if changes:
        audit.record(db, "account.profile_updated", actor=user, request=request, meta=changes)
        db.commit()
    return me_out(sess)


@router.post("/password")
def change_password(
    body: ChangePasswordIn, request: Request, db: DB, sess: CurrentSession
) -> MeOut:
    user = sess.user
    ratelimits.enforce(f"reauth:{user.id}", 10, 15 * 60)
    if not verify_password(user.password_hash, body.current_password):
        audit.record(db, "account.password_changed", actor=user, request=request,
                     success=False)
        db.commit()
        raise ApiError(401, "invalid_credentials")
    errors = new_password_errors(db, user, body.new_password)
    if errors:
        raise ApiError(422, "weak_password", errors=errors)
    set_password(db, user, body.new_password)
    invalidate_tokens(db, user.id, "password_reset")
    revoked = revoke_user_sessions(db, user.id, "password_changed", except_id=sess.id)
    grant_sudo(sess)
    audit.record(db, "account.password_changed", actor=user, request=request,
                 meta={"other_sessions_revoked": revoked})
    alerts.notify_user(db, user, "password_changed", request)
    db.commit()
    return me_out(sess)


@router.post("/email", status_code=202)
def request_email_change(
    body: EmailChangeIn, request: Request, db: DB, sess: SudoSession
) -> dict[str, str]:
    """Sends a confirmation link to the new address and an emergency-lock link to the
    current one. Same response whether or not the new address is already in use."""
    s = get_settings()
    user = sess.user
    if body.new_email == user.email:
        raise ApiError(409, "same_email")
    ratelimits.enforce(f"email-change:{user.id}", 5, 24 * 3600)
    invalidate_tokens(db, user.id, "email_change")

    if db.scalar(select(User.id).where(User.email == body.new_email)):
        enqueue(db, body.new_email, "email_change_taken", user.locale)
        taken = True
    else:
        token = issue_token(
            db, user, "email_change", timedelta(hours=s.email_change_ttl_hours),
            {"old_email": user.email, "new_email": body.new_email},
        )
        alerts.enqueue_to(
            db, body.new_email, user, "email_change_confirm", request,
            link=f"{s.public_base_url}/confirm-email#token={token}",
            hours=s.email_change_ttl_hours,
        )
        taken = False
    lock_token = issue_token(
        db, user, "emergency_lock", timedelta(days=s.emergency_lock_ttl_days),
        {"old_email": user.email, "new_email": body.new_email},
    )
    alerts.notify_user(
        db, user, "email_change_notice", request, new_email=body.new_email,
        days=s.emergency_lock_ttl_days,
        link=f"{s.public_base_url}/emergency-lock#token={lock_token}",
    )
    audit.record(db, "account.email_change_requested", actor=user, request=request,
                 meta={"new": body.new_email, "taken": taken})
    db.commit()
    return {"status": "accepted"}


# --- sessions ----------------------------------------------------------------------


def _live_sessions(db: DB, user_id: uuid.UUID) -> list[UserSession]:
    s = get_settings()
    now = utcnow()
    return list(db.scalars(
        select(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.state == "active",
            UserSession.revoked_at.is_(None),
            UserSession.absolute_expires_at > now,
            UserSession.last_seen_at > now - timedelta(minutes=s.session_idle_minutes),
        )
        .order_by(UserSession.last_seen_at.desc())
    ))


@router.get("/sessions")
def list_sessions(db: DB, sess: CurrentSession) -> list[SessionOut]:
    return [
        SessionOut(id=x.id, created_at=x.created_at, last_seen_at=x.last_seen_at, ip=x.ip,
                   user_agent=x.user_agent, current=x.id == sess.id)
        for x in _live_sessions(db, sess.user_id)
    ]


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_one(session_id: uuid.UUID, request: Request, db: DB, sess: CurrentSession) -> None:
    target = db.get(UserSession, session_id)
    if target is None or target.user_id != sess.user_id:
        raise ApiError(404, "not_found")
    revoke_session(db, target, "user_revoked")
    audit.record(db, "account.session_revoked", actor=sess.user, request=request,
                 target_type="session", target_id=target.id)
    db.commit()


@router.post("/sessions/revoke-others")
def revoke_others(request: Request, db: DB, sess: CurrentSession) -> dict[str, int]:
    n = revoke_user_sessions(db, sess.user_id, "user_revoked", except_id=sess.id)
    audit.record(db, "account.sessions_revoked", actor=sess.user, request=request,
                 meta={"count": n})
    db.commit()
    return {"revoked": n}


# --- personal API tokens -----------------------------------------------------------


@router.get("/tokens")
def list_tokens(db: DB, sess: CurrentSession) -> list[ApiTokenOut]:
    return [ApiTokenOut.model_validate(t) for t in api_tokens.list_for(db, sess.user)]


@router.post("/tokens", status_code=201)
def create_token(
    body: ApiTokenIn, request: Request, db: DB, sess: SudoSession
) -> ApiTokenCreatedOut:
    user = sess.user
    ratelimits.enforce(f"api-token:{user.id}", 10, 3600)
    try:
        row, token = api_tokens.create(db, user, name=body.name, scopes=list(body.scopes),
                                       days=body.days)
    except InvariantError as exc:
        raise ApiError(422, exc.code) from exc
    audit.record(db, "api_token.created", actor=user, request=request,
                 target_type="api_token", target_id=row.id,
                 meta={"name": row.name, "prefix": row.prefix, "scopes": row.scopes,
                       "expires_at": row.expires_at.isoformat()})
    alerts.notify_user(db, user, "api_token_created", request, token_name=row.name,
                       prefix=row.prefix, scopes=", ".join(row.scopes),
                       expires=row.expires_at.date().isoformat())
    db.commit()
    return ApiTokenCreatedOut(**ApiTokenOut.model_validate(row).model_dump(), token=token)


@router.delete("/tokens/{token_id}", status_code=204)
def revoke_token(token_id: uuid.UUID, request: Request, db: DB, sess: CurrentSession) -> None:
    row = api_tokens.revoke(db, sess.user, token_id)
    if row is None:
        raise ApiError(404, "not_found")
    audit.record(db, "api_token.revoked", actor=sess.user, request=request,
                 target_type="api_token", target_id=row.id, meta={"prefix": row.prefix})
    db.commit()
