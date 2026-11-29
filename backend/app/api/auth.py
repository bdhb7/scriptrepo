"""Unauthenticated and half-authenticated flows: login (+ second factor), logout, sudo
re-authentication, invite acceptance, self-registration, password reset, email
confirmation, emergency lock."""

import contextlib
from datetime import timedelta

from fastapi import APIRouter, Request, Response
from sqlalchemy import select

from app.api import ratelimits
from app.api.deps import DB, CurrentSession, PendingSession
from app.api.errors import ApiError
from app.config import get_settings
from app.models import User, UserSession
from app.models.base import utcnow
from app.schemas import (
    ForgotPasswordIn,
    InviteAcceptIn,
    LoginIn,
    LoginOut,
    MeOut,
    MfaVerifyIn,
    ReauthIn,
    RegisterCompleteIn,
    RegisterStartIn,
    ResetPasswordIn,
    SessionInfo,
    TokenIn,
    UserOut,
    WebAuthnIn,
)
from app.security import hibp, ratelimit
from app.security.client_ip import client_ip
from app.security.csrf import set_csrf_cookie
from app.security.passwords import (
    hash_password,
    needs_rehash,
    new_password_errors,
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
    revoke_user_sessions,
    set_session_cookie,
)
from app.services import alerts, audit, mfa, registration
from app.services.users import (
    find_valid_token,
    invalidate_tokens,
    issue_token,
    revoke_api_tokens,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def login_fail_key(email: str) -> str:
    return f"login-fail:{email}"


def mfa_fail_key(user: User) -> str:
    return f"mfa-fail:{user.id}"


def me_out(sess: UserSession) -> MeOut:
    return MeOut(
        user=UserOut.model_validate(sess.user),
        session=SessionInfo(
            sudo_until=sess.sudo_until, absolute_expires_at=sess.absolute_expires_at
        ),
    )


def start_session(
    db: DB, request: Request, response: Response, user: User, *,
    replaces: UserSession | None, state: str = "active",
) -> UserSession:
    """Always a brand-new session ID (fixation defence); the previous one is revoked."""
    if replaces is not None:
        revoke_session(db, replaces, "relogin" if state == "active" else "superseded")
    token, sess = create_session(db, user, request, state=state)
    set_session_cookie(response, token)
    set_csrf_cookie(response, token)
    return sess


def complete_login(
    db: DB, request: Request, response: Response, user: User, *,
    replaces: UserSession | None, method: str,
) -> MeOut:
    if replaces is not None and replaces.state != "active":
        revoke_session(db, replaces, "mfa_completed")
        replaces = None
    sess = start_session(db, request, response, user, replaces=replaces)
    user.last_login_at = utcnow()
    ratelimit.reset(login_fail_key(user.email))
    ratelimit.reset(mfa_fail_key(user))
    audit.record(db, "auth.login", actor=user, request=request, target_type="session",
                 target_id=sess.id, meta={"factor": method})
    if alerts.record_device(db, user, request):
        alerts.notify_user(db, user, "new_signin", request)
    db.commit()
    return me_out(sess)


@router.get("/csrf")
def csrf(request: Request, response: Response) -> dict[str, str]:
    token = set_csrf_cookie(response, request.cookies.get(get_settings().session_cookie_name))
    return {"csrf": token}


# --- login -------------------------------------------------------------------------


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: DB) -> LoginOut:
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
        if user is not None and ratelimit.count(fail_key, lockout_window) == s.login_max_failures:
            alerts.notify_admins(
                db, "login_lockout",
                f"Account: {user.email}\nIP: {ip}\nLocked for {s.login_lockout_minutes} min.",
            )
        db.commit()
        raise ApiError(401, "invalid_credentials")

    if needs_rehash(user.password_hash or ""):
        user.password_hash = hash_password(body.password)

    old = load_session(db, request)
    methods = user.usable_mfa_methods
    if methods:
        start_session(db, request, response, user, replaces=old, state="pending_mfa")
        audit.record(db, "auth.password_ok", actor=user, request=request,
                     meta={"next": "mfa"})
        db.commit()
        return LoginOut(status="mfa_required", methods=methods)
    if mfa.mfa_enforced(db, user):
        start_session(db, request, response, user, replaces=old, state="mfa_setup")
        audit.record(db, "auth.password_ok", actor=user, request=request,
                     meta={"next": "mfa_setup"})
        db.commit()
        return LoginOut(status="mfa_setup_required", methods=mfa.setup_methods(user))

    return LoginOut(
        status="ok",
        me=complete_login(db, request, response, user, replaces=old, method="password"),
    )


@router.get("/login/mfa")
def login_mfa_methods(sess: PendingSession) -> dict[str, list[str]]:
    return {"methods": sess.user.usable_mfa_methods}


def _guard_mfa(sess: UserSession) -> None:
    s = get_settings()
    try:
        ratelimit.ensure_below(mfa_fail_key(sess.user), s.mfa_max_attempts * 2,
                               s.login_lockout_minutes * 60)
    except ratelimit.RateLimited as exc:
        raise ApiError(429, "too_many_attempts", headers={"Retry-After": str(exc.retry_after)},
                       retry_after=exc.retry_after) from exc


def _mfa_failed(db: DB, request: Request, sess: UserSession, method: str) -> ApiError:
    """Count the failure; after too many on one pending session, kill it (back to step 1)."""
    s = get_settings()
    with contextlib.suppress(ratelimit.RateLimited):
        ratelimit.hit(mfa_fail_key(sess.user), s.mfa_max_attempts * 2,
                      s.login_lockout_minutes * 60)
    attempts = int((sess.data or {}).get("attempts", 0)) + 1
    sess.data = {**(sess.data or {}), "attempts": attempts}
    audit.record(db, "auth.mfa", actor=sess.user, request=request, success=False,
                 meta={"method": method})
    if attempts >= s.mfa_max_attempts:
        revoke_session(db, sess, "mfa_failed")
        db.commit()
        return ApiError(401, "mfa_session_expired")
    db.commit()
    return ApiError(401, "invalid_code")


@router.post("/login/verify")
def login_verify(
    body: MfaVerifyIn, request: Request, response: Response, db: DB, sess: PendingSession
) -> LoginOut:
    user = sess.user
    _guard_mfa(sess)
    allowed = user.usable_mfa_methods
    if body.method != "recovery" and body.method not in allowed:
        raise ApiError(400, "method_not_available")

    if body.method == "totp":
        ok = mfa.verify_totp(db, user, body.code)
    elif body.method == "email":
        ok = mfa.verify_email_otp(db, user, body.code)
    else:
        ok = mfa.use_recovery_code(db, user, body.code)
    if not ok:
        raise _mfa_failed(db, request, sess, body.method)

    if body.method == "recovery":
        alerts.notify_user(db, user, "recovery_code_used", request,
                           remaining=mfa.recovery_remaining(db, user))
    return LoginOut(
        status="ok",
        me=complete_login(db, request, response, user, replaces=sess, method=body.method),
    )


@router.post("/login/email-code", status_code=204)
def login_email_code(request: Request, db: DB, sess: PendingSession) -> None:
    user = sess.user
    if "email" not in user.usable_mfa_methods:
        raise ApiError(400, "method_not_available")
    ratelimits.enforce(f"email-otp-send:{user.id}", 3, 10 * 60)
    mfa.send_email_otp(db, user)
    db.commit()


@router.post("/login/webauthn/options")
def login_webauthn_options(db: DB, sess: PendingSession) -> dict:
    if "webauthn" not in sess.user.usable_mfa_methods:
        raise ApiError(400, "method_not_available")
    options, challenge = mfa.authentication_options(sess.user)
    mfa.store_challenge(sess, "login", challenge)
    db.commit()
    return {"publicKey": options}


@router.post("/login/webauthn/verify")
def login_webauthn_verify(
    body: WebAuthnIn, request: Request, response: Response, db: DB, sess: PendingSession
) -> LoginOut:
    _guard_mfa(sess)
    challenge = mfa.pop_challenge(sess, "login")
    cred = mfa.verify_authentication(db, sess.user, body.credential, challenge) \
        if challenge else None
    if cred is None:
        raise _mfa_failed(db, request, sess, "webauthn")
    return LoginOut(
        status="ok",
        me=complete_login(db, request, response, sess.user, replaces=sess, method="webauthn"),
    )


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
    return me_out(sess)


# --- sudo mode ---------------------------------------------------------------------


@router.post("/reauth")
def reauth(body: ReauthIn, request: Request, sess: CurrentSession, db: DB) -> MeOut:
    ratelimits.enforce(f"reauth:{sess.user_id}", 10, 15 * 60)
    user = sess.user
    if body.password is not None:
        ok, method = verify_password(user.password_hash, body.password), "password"
    else:
        ok, method = mfa.verify_totp(db, user, body.code or ""), "totp"
    if not ok:
        audit.record(db, "auth.reauth", actor=user, request=request, success=False,
                     meta={"method": method})
        db.commit()
        raise ApiError(401, "invalid_credentials" if method == "password" else "invalid_code")
    grant_sudo(sess)
    audit.record(db, "auth.reauth", actor=user, request=request, meta={"method": method})
    db.commit()
    return me_out(sess)


@router.post("/reauth/webauthn/options")
def reauth_webauthn_options(db: DB, sess: CurrentSession) -> dict:
    if not sess.user.passkeys:
        raise ApiError(400, "method_not_available")
    options, challenge = mfa.authentication_options(sess.user)
    mfa.store_challenge(sess, "reauth", challenge)
    db.commit()
    return {"publicKey": options}


@router.post("/reauth/webauthn/verify")
def reauth_webauthn_verify(
    body: WebAuthnIn, request: Request, db: DB, sess: CurrentSession
) -> MeOut:
    ratelimits.enforce(f"reauth:{sess.user_id}", 10, 15 * 60)
    challenge = mfa.pop_challenge(sess, "reauth")
    cred = mfa.verify_authentication(db, sess.user, body.credential, challenge) \
        if challenge else None
    if cred is None:
        audit.record(db, "auth.reauth", actor=sess.user, request=request, success=False,
                     meta={"method": "webauthn"})
        db.commit()
        raise ApiError(401, "invalid_code")
    grant_sudo(sess)
    audit.record(db, "auth.reauth", actor=sess.user, request=request,
                 meta={"method": "webauthn"})
    db.commit()
    return me_out(sess)


# --- invite ------------------------------------------------------------------------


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
    errors = new_password_errors(db, user, body.password)
    if errors:
        raise ApiError(422, "weak_password", errors=errors)

    set_password(db, user, body.password)
    user.status = "active"
    row.used_at = utcnow()
    invalidate_tokens(db, user.id, "invite")
    audit.record(db, "user.invite_accepted", actor=user, request=request,
                 target_type="user", target_id=user.id)
    db.commit()


# --- self-registration -------------------------------------------------------------


def _require_registration(db: DB) -> None:
    if not registration.enabled(db):
        raise ApiError(404, "registration_disabled")


@router.post("/register/start", status_code=202)
def register_start(body: RegisterStartIn, request: Request, db: DB) -> dict[str, str]:
    """Email a 6-digit code. Same response whether or not the address has an account."""
    _require_registration(db)
    ratelimits.enforce(f"register-ip:{client_ip(request)}", 10, 15 * 60)
    if not registration.domain_allowed(db, body.email):
        raise ApiError(422, "email_domain_not_allowed")
    try:
        # Silent per-address cap so the endpoint cannot be used to mail-bomb someone.
        ratelimit.hit(f"register-email:{body.email}", 3, 3600)
        outcome = registration.start(db, body.email, body.display_name, body.locale)
    except ratelimit.RateLimited:
        outcome = "throttled"
    audit.record(db, "auth.register_requested", actor_email=body.email, request=request,
                 meta={"outcome": outcome})
    db.commit()
    return {"status": "accepted"}


@router.post("/register/complete", status_code=204)
def register_complete(body: RegisterCompleteIn, request: Request, db: DB) -> None:
    _require_registration(db)
    ratelimits.enforce(f"token-check:{client_ip(request)}", 30, 15 * 60)
    if not registration.domain_allowed(db, body.email):
        raise ApiError(422, "email_domain_not_allowed")
    try:
        row = registration.check_code(db, body.email, body.code)
    except registration.RegistrationError as exc:
        audit.record(db, "auth.register_failed", actor_email=body.email, request=request,
                     success=False, meta={"reason": exc.code})
        db.commit()
        raise ApiError(400, exc.code) from exc
    # A weak password does not use up the code: the visitor can retry with another one.
    errors = policy_errors(body.password, body.email)
    if not errors and hibp.is_breached(body.password):
        errors = ["password_breached"]
    if errors:
        db.commit()
        raise ApiError(422, "weak_password", errors=errors)
    try:
        user = registration.create_user(db, row)
    except registration.RegistrationError as exc:
        db.commit()
        raise ApiError(409, exc.code) from exc
    set_password(db, user, body.password)
    audit.record(db, "user.self_registered", actor=user, request=request,
                 target_type="user", target_id=user.id)
    alerts.notify_admins(db, "user_registered",
                         f"Account: {user.email}\nName: {user.display_name}")
    db.commit()


# --- forgotten password ------------------------------------------------------------


@router.post("/password/forgot", status_code=202)
def forgot_password(body: ForgotPasswordIn, request: Request, db: DB) -> dict[str, str]:
    """Same response whether or not the account exists."""
    s = get_settings()
    ratelimits.enforce(f"forgot-ip:{client_ip(request)}", 10, 15 * 60)
    user = db.scalar(select(User).where(User.email == body.email))
    try:
        # Silent per-address cap so the endpoint cannot be used to mail-bomb someone.
        ratelimit.hit(f"forgot-email:{body.email}", 3, 3600)
        allowed = True
    except ratelimit.RateLimited:
        allowed = False
    if user is not None and user.status == "active" and allowed:
        invalidate_tokens(db, user.id, "password_reset")
        token = issue_token(db, user, "password_reset", timedelta(minutes=s.reset_ttl_minutes))
        alerts.notify_user(
            db, user, "password_reset", request,
            link=f"{s.public_base_url}/reset-password#token={token}",
            minutes=s.reset_ttl_minutes,
        )
    audit.record(db, "auth.password_forgot", actor=user, actor_email=body.email,
                 request=request, success=user is not None,
                 meta={} if allowed else {"throttled": True})
    db.commit()
    return {"status": "accepted"}


def _reset_token(db: DB, request: Request, token: str):
    ratelimits.enforce(f"token-check:{client_ip(request)}", 30, 15 * 60)
    row = find_valid_token(db, token, "password_reset")
    if row is None or row.user.status != "active":
        raise ApiError(400, "invalid_token")
    return row


@router.post("/password/reset/check")
def reset_check(body: TokenIn, request: Request, db: DB) -> dict[str, str]:
    return {"email": _reset_token(db, request, body.token).user.email}


@router.post("/password/reset", status_code=204)
def reset_password(body: ResetPasswordIn, request: Request, response: Response, db: DB) -> None:
    row = _reset_token(db, request, body.token)
    user = row.user
    errors = new_password_errors(db, user, body.password)
    if errors:
        raise ApiError(422, "weak_password", errors=errors)
    set_password(db, user, body.password)
    row.used_at = utcnow()
    invalidate_tokens(db, user.id, "password_reset")
    revoke_user_sessions(db, user.id, "password_reset")
    ratelimit.reset(login_fail_key(user.email))
    audit.record(db, "auth.password_reset", actor=user, request=request,
                 target_type="user", target_id=user.id)
    alerts.notify_user(db, user, "password_changed", request)
    db.commit()
    # The browser that reset the password is not signed in (the second factor still applies).
    clear_session_cookie(response)


# --- email change confirmation and emergency lock ----------------------------------


@router.post("/email/confirm")
def confirm_email(body: TokenIn, request: Request, db: DB) -> dict[str, str]:
    s = get_settings()
    ratelimits.enforce(f"token-check:{client_ip(request)}", 30, 15 * 60)
    row = find_valid_token(db, body.token, "email_change")
    if row is None or row.user.status != "active":
        raise ApiError(400, "invalid_token")
    user = row.user
    old_email, new_email = user.email, row.payload.get("new_email", "")
    if old_email != row.payload.get("old_email"):
        raise ApiError(400, "invalid_token")
    if db.scalar(select(User.id).where(User.email == new_email)):
        raise ApiError(409, "email_taken")

    user.email = new_email
    row.used_at = utcnow()
    invalidate_tokens(db, user.id, "email_change")
    revoke_user_sessions(db, user.id, "email_changed")
    ratelimit.reset(login_fail_key(old_email))
    lock_token = issue_token(
        db, user, "emergency_lock", timedelta(days=s.emergency_lock_ttl_days),
        {"old_email": old_email, "new_email": new_email},
    )
    audit.record(db, "user.email_changed", actor=user, request=request, target_type="user",
                 target_id=user.id, meta={"old": old_email, "new": new_email})
    alerts.enqueue_to(
        db, old_email, user, "email_changed", request, new_email=new_email,
        days=s.emergency_lock_ttl_days,
        link=f"{s.public_base_url}/emergency-lock#token={lock_token}",
    )
    db.commit()
    return {"email": new_email}


def _lock_token(db: DB, request: Request, token: str):
    ratelimits.enforce(f"token-check:{client_ip(request)}", 30, 15 * 60)
    row = find_valid_token(db, token, "emergency_lock")
    if row is None:
        raise ApiError(400, "invalid_token")
    return row


@router.post("/emergency-lock/check")
def emergency_lock_check(body: TokenIn, request: Request, db: DB) -> dict[str, str]:
    return {"email": _lock_token(db, request, body.token).payload.get("old_email", "")}


@router.post("/emergency-lock", status_code=204)
def emergency_lock(body: TokenIn, request: Request, db: DB) -> None:
    """Owner of the previous address says "not me": lock the account, cancel/undo the
    email change and kill every session. Deliberately bypasses the last-admin invariant;
    recover with `python -m app.cli create-admin` if needed."""
    row = _lock_token(db, request, body.token)
    user = row.user
    old_email = row.payload.get("old_email", "")
    restored = False
    if old_email and user.email != old_email and not db.scalar(
        select(User.id).where(User.email == old_email)
    ):
        user.email = old_email
        restored = True
    user.status = "disabled"
    row.used_at = utcnow()
    for purpose in ("emergency_lock", "email_change", "password_reset", "email_otp"):
        invalidate_tokens(db, user.id, purpose)
    revoke_user_sessions(db, user.id, "emergency_lock")
    revoke_api_tokens(db, user.id)
    audit.record(db, "user.emergency_locked", actor_email=old_email, request=request,
                 target_type="user", target_id=user.id, meta={"email_restored": restored})
    alerts.notify_admins(
        db, "emergency_lock",
        f"Account: {user.email}\nIP: {client_ip(request)}\n"
        "The owner reported an unauthorised email change. Review and re-enable manually.",
    )
    db.commit()
