import contextlib

from fastapi import APIRouter, Request, Response
from sqlalchemy import select

from app.api import ratelimits
from app.api.deps import DB, CurrentSession
from app.api.errors import ApiError
from app.config import get_settings
from app.models import User, UserSession
from app.models.base import utcnow
from app.schemas import (
    InviteAcceptIn,
    LoginIn,
    MeOut,
    PasswordIn,
    SessionInfo,
    TokenIn,
    UserOut,
)
from app.security import ratelimit
from app.security.client_ip import client_ip
from app.security.csrf import set_csrf_cookie
from app.security.passwords import (
    hash_password,
    needs_rehash,
    policy_errors,
    set_password,
    verify_password,
)
from app.security.sessions import (
    clear_session_cookie,
    create_session,
    grant_sudo,
    load_session,
    revoke_session,
    set_session_cookie,
)
from app.services import audit
from app.services.users import find_valid_token, invalidate_tokens

router = APIRouter(prefix="/api/auth", tags=["auth"])


def login_fail_key(email: str) -> str:
    return f"login-fail:{email}"


def _me(sess: UserSession) -> MeOut:
    return MeOut(
        user=UserOut.model_validate(sess.user),
        session=SessionInfo(
            sudo_until=sess.sudo_until, absolute_expires_at=sess.absolute_expires_at
        ),
    )


@router.get("/csrf")
def csrf(request: Request, response: Response) -> dict[str, str]:
    token = set_csrf_cookie(response, request.cookies.get(get_settings().session_cookie_name))
    return {"csrf": token}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: DB) -> MeOut:
    s = get_settings()
    ip = client_ip(request)
    fail_key = login_fail_key(body.email)
    lockout_window = s.login_lockout_minutes * 60

    try:
        ratelimit.hit(f"login-ip:{ip}", s.login_ip_limit, s.login_ip_window_minutes * 60)
        # Keyed on the submitted email, so existing and unknown accounts behave the same.
        ratelimit.ensure_below(fail_key, s.login_max_failures, lockout_window)
    except ratelimit.RateLimited as exc:
        audit.record(
            db, "auth.login", actor_email=body.email, request=request, success=False,
            meta={"reason": "locked_out"},
        )
        db.commit()
        raise ApiError(
            429, "too_many_attempts", headers={"Retry-After": str(exc.retry_after)},
            retry_after=exc.retry_after,
        ) from exc

    user = db.scalar(select(User).where(User.email == body.email))
    password_ok = verify_password(user.password_hash if user else None, body.password)
    if user is None or not password_ok or user.status != "active":
        with contextlib.suppress(ratelimit.RateLimited):
            ratelimit.hit(fail_key, s.login_max_failures, lockout_window)
        audit.record(
            db, "auth.login", actor=user, actor_email=body.email, request=request,
            success=False,
            meta={"reason": "bad_credentials" if not password_ok else f"user_{user.status}"},
        )
        db.commit()
        raise ApiError(401, "invalid_credentials")

    if needs_rehash(user.password_hash or ""):
        user.password_hash = hash_password(body.password)

    # Session fixation: always issue a brand-new session, drop any existing one.
    old = load_session(db, request)
    if old is not None:
        revoke_session(db, old, "relogin")

    token, sess = create_session(db, user, request)
    user.last_login_at = utcnow()
    ratelimit.reset(fail_key)
    audit.record(db, "auth.login", actor=user, request=request, target_type="session",
                 target_id=sess.id)
    db.commit()

    set_session_cookie(response, token)
    set_csrf_cookie(response, token)
    return _me(sess)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: DB) -> None:
    sess = load_session(db, request)
    if sess is not None:
        revoke_session(db, sess, "logout")
        audit.record(db, "auth.logout", actor=sess.user, request=request,
                     target_type="session", target_id=sess.id)
        db.commit()
    clear_session_cookie(response)
    set_csrf_cookie(response, None)


@router.get("/me")
def me(sess: CurrentSession) -> MeOut:
    return _me(sess)


@router.post("/reauth")
def reauth(body: PasswordIn, request: Request, sess: CurrentSession, db: DB) -> MeOut:
    ratelimits.enforce(f"reauth:{sess.user_id}", 10, 15 * 60)
    if not verify_password(sess.user.password_hash, body.password):
        audit.record(db, "auth.reauth", actor=sess.user, request=request, success=False)
        db.commit()
        raise ApiError(401, "invalid_credentials")
    grant_sudo(sess)
    audit.record(db, "auth.reauth", actor=sess.user, request=request)
    db.commit()
    return _me(sess)


@router.post("/invite/check")
def invite_check(body: TokenIn, request: Request, db: DB) -> dict[str, str]:
    ratelimits.enforce(f"token-check:{client_ip(request)}", 30, 15 * 60)
    row = find_valid_token(db, body.token, "invite")
    if row is None or row.user.status != "invited":
        raise ApiError(400, "invalid_token")
    return {"email": row.user.email, "display_name": row.user.display_name}


@router.post("/invite/accept", status_code=204)
def invite_accept(body: InviteAcceptIn, request: Request, db: DB) -> None:
    ratelimits.enforce(f"token-check:{client_ip(request)}", 30, 15 * 60)
    row = find_valid_token(db, body.token, "invite")
    if row is None or row.user.status != "invited":
        raise ApiError(400, "invalid_token")
    user = row.user
    errors = policy_errors(body.password, user.email)
    if errors:
        raise ApiError(422, "weak_password", errors=errors)

    set_password(db, user, body.password)
    user.status = "active"
    row.used_at = utcnow()
    invalidate_tokens(db, user.id, "invite")
    audit.record(db, "user.invite_accepted", actor=user, request=request,
                 target_type="user", target_id=user.id)
    db.commit()
