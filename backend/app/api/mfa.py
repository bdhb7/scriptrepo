"""Second-factor enrolment and removal for the signed-in user.

Enrolment is allowed from a full session in sudo mode, or from an `mfa_setup` session
(password verified, a second factor is mandatory but none is configured yet). Finishing
enrolment from an `mfa_setup` session upgrades it to a full session with a new ID.
"""

import io
import uuid

import segno
from fastapi import APIRouter, Request, Response

from app.api.auth import complete_login
from app.api.deps import DB, AnySession, EnrollingSession, SudoSession
from app.api.errors import ApiError
from app.api.ratelimits import enforce
from app.models import UserSession, WebAuthnCredential
from app.schemas import (
    CodeIn,
    EnrollOut,
    MfaStatusOut,
    PasskeyRegisterIn,
    RecoveryCodesOut,
    TotpSetupOut,
)
from app.services import alerts, audit, mfa
from app.services.users import InvariantError

router = APIRouter(prefix="/api/account/mfa", tags=["mfa"])

METHOD_LABELS = {"totp": "TOTP", "webauthn": "passkey", "email": "email OTP"}


@router.get("")
def get_status(db: DB, sess: AnySession) -> MfaStatusOut:
    if sess.state == "pending_mfa":
        raise ApiError(401, "mfa_pending")
    return MfaStatusOut.model_validate(mfa.status(db, sess.user))


def _enrolled(
    db: DB, request: Request, response: Response, sess: UserSession, method: str
) -> EnrollOut:
    user = sess.user
    codes = None
    if mfa.recovery_remaining(db, user) == 0:
        codes = mfa.generate_recovery_codes(db, user)
    audit.record(db, "mfa.enabled", actor=user, request=request, meta={"method": method})
    if sess.state == "mfa_setup":
        me = complete_login(db, request, response, user, replaces=sess, method=method)
        return EnrollOut(recovery_codes=codes, me=me)
    db.commit()
    return EnrollOut(recovery_codes=codes)


def _removed(db: DB, request: Request, sess: UserSession, method: str) -> None:
    user = sess.user
    mfa.after_removal(db, user)
    audit.record(db, "mfa.disabled", actor=user, request=request, meta={"method": method})
    alerts.notify_user(db, user, "mfa_disabled", request, method=METHOD_LABELS[method],
                       actor=user.email)
    alerts.notify_admins(db, "mfa_disabled",
                         f"Account: {user.email}\nMethod: {METHOD_LABELS[method]}\nBy: self",
                         exclude=user)
    db.commit()


def _ensure_can_remove(db: DB, sess: UserSession, method: str) -> None:
    try:
        mfa.ensure_can_remove(db, sess.user, method)
    except InvariantError as exc:
        raise ApiError(409, exc.code) from exc


# --- TOTP --------------------------------------------------------------------------


@router.post("/totp/setup")
def totp_setup(db: DB, sess: EnrollingSession) -> TotpSetupOut:
    if sess.user.totp_enabled_at is not None:
        raise ApiError(409, "already_enabled")
    secret, uri = mfa.begin_totp(sess.user)
    db.commit()
    # Standalone SVG with xmlns (svg_inline() omits it, and an <img> then renders nothing),
    # white background so it scans in dark mode, and the standard 4-module quiet zone.
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=4, xmldecl=False,
                                    light="#fff", dark="#000")
    qr = buf.getvalue().decode()
    return TotpSetupOut(secret=secret, uri=uri, qr_svg=qr)


@router.post("/totp/confirm")
def totp_confirm(
    body: CodeIn, request: Request, response: Response, db: DB, sess: EnrollingSession
) -> EnrollOut:
    enforce(f"mfa-enroll:{sess.user_id}", 10, 15 * 60)
    if sess.user.totp_enabled_at is not None:
        raise ApiError(409, "already_enabled")
    if not mfa.confirm_totp(sess.user, body.code):
        raise ApiError(400, "invalid_code")
    return _enrolled(db, request, response, sess, "totp")


@router.delete("/totp", status_code=204)
def totp_remove(request: Request, db: DB, sess: SudoSession) -> None:
    if sess.user.totp_enabled_at is None:
        raise ApiError(404, "not_found")
    _ensure_can_remove(db, sess, "totp")
    mfa.disable_totp(sess.user)
    _removed(db, request, sess, "totp")


# --- email OTP (not for admins) ----------------------------------------------------


def _email_allowed(sess: UserSession) -> None:
    if sess.user.is_admin:
        raise ApiError(403, "admin_email_otp_forbidden")


@router.post("/email/setup", status_code=204)
def email_setup(db: DB, sess: EnrollingSession) -> None:
    _email_allowed(sess)
    if sess.user.email_otp_enabled:
        raise ApiError(409, "already_enabled")
    enforce(f"email-otp-send:{sess.user_id}", 3, 10 * 60)
    mfa.send_email_otp(db, sess.user)
    db.commit()


@router.post("/email/confirm")
def email_confirm(
    body: CodeIn, request: Request, response: Response, db: DB, sess: EnrollingSession
) -> EnrollOut:
    _email_allowed(sess)
    if sess.user.email_otp_enabled:
        raise ApiError(409, "already_enabled")
    if not mfa.verify_email_otp(db, sess.user, body.code):
        db.commit()  # keep the attempt counter
        raise ApiError(400, "invalid_code")
    sess.user.email_otp_enabled = True
    return _enrolled(db, request, response, sess, "email")


@router.delete("/email", status_code=204)
def email_remove(request: Request, db: DB, sess: SudoSession) -> None:
    if not sess.user.email_otp_enabled:
        raise ApiError(404, "not_found")
    _ensure_can_remove(db, sess, "email")
    sess.user.email_otp_enabled = False
    _removed(db, request, sess, "email")


# --- WebAuthn / passkeys -----------------------------------------------------------


@router.post("/webauthn/register/options")
def webauthn_register_options(db: DB, sess: EnrollingSession) -> dict:
    if len(sess.user.passkeys) >= 10:
        raise ApiError(409, "too_many_passkeys")
    options, challenge = mfa.registration_options(sess.user)
    mfa.store_challenge(sess, "register", challenge)
    db.commit()
    return {"publicKey": options}


@router.post("/webauthn/register")
def webauthn_register(
    body: PasskeyRegisterIn, request: Request, response: Response, db: DB,
    sess: EnrollingSession,
) -> EnrollOut:
    enforce(f"mfa-enroll:{sess.user_id}", 10, 15 * 60)
    challenge = mfa.pop_challenge(sess, "register")
    if challenge is None:
        db.commit()
        raise ApiError(400, "webauthn_invalid")
    try:
        mfa.finish_registration(db, sess.user, body.credential, challenge, body.name)
    except InvariantError as exc:
        db.commit()  # the challenge stays consumed
        raise ApiError(400, exc.code) from exc
    return _enrolled(db, request, response, sess, "webauthn")


@router.delete("/webauthn/{credential_id}", status_code=204)
def webauthn_remove(credential_id: uuid.UUID, request: Request, db: DB, sess: SudoSession) -> None:
    cred = db.get(WebAuthnCredential, credential_id)
    if cred is None or cred.user_id != sess.user_id:
        raise ApiError(404, "not_found")
    if len(sess.user.passkeys) == 1:
        _ensure_can_remove(db, sess, "webauthn")
    db.delete(cred)
    _removed(db, request, sess, "webauthn")


# --- recovery codes ----------------------------------------------------------------


@router.post("/recovery-codes")
def regenerate_recovery_codes(request: Request, db: DB, sess: SudoSession) -> RecoveryCodesOut:
    if not sess.user.mfa_enabled:
        raise ApiError(409, "mfa_not_enabled")
    codes = mfa.generate_recovery_codes(db, sess.user)
    audit.record(db, "mfa.recovery_codes_regenerated", actor=sess.user, request=request)
    db.commit()
    return RecoveryCodesOut(recovery_codes=codes)
