"""Second factors: TOTP, email OTP, WebAuthn passkeys and recovery codes."""

import base64
import os
import secrets
import time
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json_dict
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidCBORData,
    InvalidJSONStructure,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.config import get_settings
from app.email.sender import enqueue
from app.models import RecoveryCode, User, UserSession, UserToken, WebAuthnCredential
from app.models.base import utcnow
from app.security import totp
from app.security.crypto import decrypt, encrypt, keyed_hash
from app.security.tokens import constant_time_eq
from app.services import settings_store
from app.services.users import InvariantError, invalidate_tokens

ISSUER = "ScriptRepo"
CHALLENGE_TTL_SECONDS = 300
_WEBAUTHN_ERRORS = (
    InvalidAuthenticationResponse, InvalidRegistrationResponse, InvalidJSONStructure,
    InvalidCBORData, KeyError, ValueError, TypeError,
)


# --- policy ----------------------------------------------------------------------


def mfa_enforced(db: Session, user: User) -> bool:
    return user.is_admin or user.mfa_required or bool(settings_store.get(db, "enforce_mfa_all"))


def setup_methods(user: User) -> list[str]:
    """Methods the user may enrol."""
    return ["totp", "webauthn"] if user.is_admin else ["totp", "webauthn", "email"]


def status(db: Session, user: User) -> dict[str, Any]:
    return {
        "methods": user.mfa_methods,
        "usable_methods": user.usable_mfa_methods,
        "enforced": mfa_enforced(db, user),
        "setup_methods": setup_methods(user),
        "passkeys": [
            {"id": c.id, "name": c.name, "created_at": c.created_at,
             "last_used_at": c.last_used_at, "backed_up": c.backed_up}
            for c in user.passkeys
        ],
        "recovery_codes_remaining": recovery_remaining(db, user),
    }


def ensure_can_remove(db: Session, user: User, method: str) -> None:
    remaining = [m for m in user.mfa_methods if m != method]
    if user.is_admin and not any(m in ("totp", "webauthn") for m in remaining):
        raise InvariantError("admin_requires_mfa")
    if not remaining and mfa_enforced(db, user):
        raise InvariantError("mfa_required")


def after_removal(db: Session, user: User) -> None:
    db.flush()
    db.refresh(user, ["passkeys"])
    if not user.mfa_enabled:
        clear_recovery_codes(db, user)


def reset_all(db: Session, user: User) -> list[str]:
    """Admin reset: remove every factor. Returns the methods that were removed."""
    removed = user.mfa_methods
    disable_totp(user)
    user.email_otp_enabled = False
    db.execute(delete(WebAuthnCredential).where(WebAuthnCredential.user_id == user.id))
    clear_recovery_codes(db, user)
    invalidate_tokens(db, user.id, "email_otp")
    db.flush()
    db.refresh(user, ["passkeys"])
    return removed


# --- TOTP ------------------------------------------------------------------------


def _aad(user: User) -> bytes:
    return user.id.bytes


def begin_totp(user: User) -> tuple[str, str]:
    """Generate a pending secret. Returns (secret, otpauth URI)."""
    secret = totp.new_secret()
    user.totp_pending_enc = encrypt(secret.encode(), aad=_aad(user))
    return secret, totp.provisioning_uri(secret, user.email, ISSUER)


def confirm_totp(user: User, code: str) -> bool:
    if user.totp_pending_enc is None:
        return False
    secret = decrypt(user.totp_pending_enc, aad=_aad(user)).decode()
    step = totp.match_step(secret, code, last_step=None)
    if step is None:
        return False
    user.totp_secret_enc = user.totp_pending_enc
    user.totp_pending_enc = None
    user.totp_enabled_at = utcnow()
    user.totp_last_step = step
    return True


def verify_totp(db: Session, user: User, code: str) -> bool:
    if user.totp_secret_enc is None or user.totp_enabled_at is None:
        return False
    secret = decrypt(user.totp_secret_enc, aad=_aad(user)).decode()
    step = totp.match_step(secret, code, last_step=user.totp_last_step)
    if step is None:
        return False
    # Atomic anti-replay: only one request can advance past a given step.
    claimed = db.execute(
        update(User)
        .where(User.id == user.id,
               or_(User.totp_last_step.is_(None), User.totp_last_step < step))
        .values(totp_last_step=step)
    ).rowcount
    return claimed == 1


def disable_totp(user: User) -> None:
    user.totp_secret_enc = None
    user.totp_pending_enc = None
    user.totp_enabled_at = None
    user.totp_last_step = None


# --- recovery codes --------------------------------------------------------------


def _normalize_code(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch.isalnum())


def _recovery_hash(user: User, code: str) -> str:
    return keyed_hash(f"{user.id}:{_normalize_code(code)}", purpose="recovery")


def generate_recovery_codes(db: Session, user: User) -> list[str]:
    """Replace all codes. Each has 50 bits of entropy (10 base32 chars)."""
    clear_recovery_codes(db, user)
    codes = []
    for _ in range(get_settings().recovery_code_count):
        raw = base64.b32encode(secrets.token_bytes(10)).decode().lower()[:10]
        code = f"{raw[:5]}-{raw[5:]}"
        codes.append(code)
        db.add(RecoveryCode(user_id=user.id, code_hash=_recovery_hash(user, code)))
    db.flush()
    return codes


def use_recovery_code(db: Session, user: User, code: str) -> bool:
    if len(_normalize_code(code)) != 10:
        return False
    claimed = db.execute(
        update(RecoveryCode)
        .where(RecoveryCode.user_id == user.id,
               RecoveryCode.code_hash == _recovery_hash(user, code),
               RecoveryCode.used_at.is_(None))
        .values(used_at=utcnow())
    ).rowcount
    return claimed == 1


def recovery_remaining(db: Session, user: User) -> int:
    return db.scalar(
        select(func.count()).select_from(RecoveryCode)
        .where(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))
    ) or 0


def clear_recovery_codes(db: Session, user: User) -> None:
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))


# --- email OTP -------------------------------------------------------------------


def send_email_otp(db: Session, user: User) -> None:
    s = get_settings()
    invalidate_tokens(db, user.id, "email_otp")
    code = f"{secrets.randbelow(10**6):06d}"
    row_id = uuid.uuid4()
    db.add(UserToken(
        id=row_id, user_id=user.id, purpose="email_otp",
        # Keyed with the row id: equal codes never collide on the unique column.
        token_hash=keyed_hash(f"{row_id}:{code}", purpose="email_otp"),
        expires_at=utcnow() + timedelta(minutes=s.email_otp_ttl_minutes),
    ))
    db.flush()
    enqueue(db, user.email, "email_otp", user.locale, code=code,
            minutes=s.email_otp_ttl_minutes)


def verify_email_otp(db: Session, user: User, code: str) -> bool:
    """Caller must commit even on failure so the attempt counter sticks."""
    row = db.scalar(
        select(UserToken)
        .where(UserToken.user_id == user.id, UserToken.purpose == "email_otp",
               UserToken.used_at.is_(None), UserToken.expires_at > utcnow())
        .order_by(UserToken.created_at.desc())
        .limit(1)
        .with_for_update(of=UserToken)
    )
    if row is None:
        return False
    row.attempts += 1
    if row.attempts > get_settings().email_otp_max_attempts:
        row.used_at = utcnow()
        return False
    code = code.strip().replace(" ", "")
    ok = constant_time_eq(keyed_hash(f"{row.id}:{code}", purpose="email_otp"), row.token_hash)
    if ok:
        row.used_at = utcnow()
    return ok


# --- WebAuthn --------------------------------------------------------------------


def store_challenge(sess: UserSession, purpose: str, challenge: bytes) -> None:
    sess.data = {
        **(sess.data or {}),
        "webauthn": {"purpose": purpose, "challenge": bytes_to_base64url(challenge),
                     "exp": int(time.time()) + CHALLENGE_TTL_SECONDS},
    }


def pop_challenge(sess: UserSession, purpose: str) -> bytes | None:
    """Single use: the challenge is removed whether or not verification succeeds."""
    data = dict(sess.data or {})
    entry = data.pop("webauthn", None)
    sess.data = data
    if not entry or entry.get("purpose") != purpose or entry.get("exp", 0) < time.time():
        return None
    return base64url_to_bytes(entry["challenge"])


def _descriptors(user: User) -> list[PublicKeyCredentialDescriptor]:
    out = []
    for c in user.passkeys:
        transports = []
        for t in c.transports or []:
            try:
                transports.append(AuthenticatorTransport(t))
            except ValueError:
                continue
        out.append(PublicKeyCredentialDescriptor(id=c.credential_id, transports=transports))
    return out


def registration_options(user: User) -> tuple[dict[str, Any], bytes]:
    s = get_settings()
    if user.webauthn_user_handle is None:
        user.webauthn_user_handle = os.urandom(32)
    opts = generate_registration_options(
        rp_id=s.rp_id,
        rp_name=ISSUER,
        user_name=user.email,
        user_id=user.webauthn_user_handle,
        user_display_name=user.display_name,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=_descriptors(user),
    )
    return options_to_json_dict(opts), opts.challenge


def finish_registration(
    db: Session, user: User, credential: dict[str, Any], challenge: bytes, name: str
) -> WebAuthnCredential:
    s = get_settings()
    try:
        verified = verify_registration_response(
            credential=credential, expected_challenge=challenge,
            expected_rp_id=s.rp_id, expected_origin=s.public_origin,
        )
    except _WEBAUTHN_ERRORS as exc:
        raise InvariantError("webauthn_invalid") from exc
    if db.scalar(select(WebAuthnCredential.id).where(
        WebAuthnCredential.credential_id == verified.credential_id
    )):
        raise InvariantError("webauthn_exists")
    transports = credential.get("response", {}).get("transports") or []
    row = WebAuthnCredential(
        user_id=user.id,
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        transports=[t for t in transports if isinstance(t, str)][:8],
        name=name,
        backed_up=bool(verified.credential_backed_up),
    )
    db.add(row)
    db.flush()
    db.refresh(user, ["passkeys"])
    return row


def authentication_options(user: User) -> tuple[dict[str, Any], bytes]:
    opts = generate_authentication_options(
        rp_id=get_settings().rp_id,
        allow_credentials=_descriptors(user),
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return options_to_json_dict(opts), opts.challenge


def verify_authentication(
    db: Session, user: User, credential: dict[str, Any], challenge: bytes
) -> WebAuthnCredential | None:
    s = get_settings()
    try:
        raw_id = base64url_to_bytes(str(credential.get("rawId") or credential["id"]))
    except _WEBAUTHN_ERRORS:
        return None
    row = db.scalar(select(WebAuthnCredential).where(
        WebAuthnCredential.user_id == user.id, WebAuthnCredential.credential_id == raw_id
    ))
    if row is None:
        return None
    try:
        verified = verify_authentication_response(
            credential=credential, expected_challenge=challenge,
            expected_rp_id=s.rp_id, expected_origin=s.public_origin,
            credential_public_key=row.public_key,
            credential_current_sign_count=row.sign_count,
        )
    except _WEBAUTHN_ERRORS:
        return None
    row.sign_count = verified.new_sign_count
    row.last_used_at = utcnow()
    return row
