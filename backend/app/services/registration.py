"""Self-registration: the visitor proves control of an email address with a 6-digit code,
then picks a password. The account is created only after the code is verified.

Switched on/off (and limited to email domains) from the admin settings page."""

import secrets
import uuid
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.email.sender import enqueue
from app.models import Registration, User
from app.models.base import utcnow
from app.security.crypto import keyed_hash
from app.security.tokens import constant_time_eq
from app.services import settings_store


class RegistrationError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def enabled(db: Session) -> bool:
    return bool(settings_store.get(db, "self_registration_enabled"))


def domain_allowed(db: Session, email: str) -> bool:
    domains = settings_store.get(db, "self_registration_domains") or []
    return not domains or email.rsplit("@", 1)[-1] in domains


def _hash(row_id: uuid.UUID, code: str) -> str:
    return keyed_hash(f"{row_id}:{code}", purpose="registration")


def start(db: Session, email: str, display_name: str, locale: str) -> str:
    """Queue the right email for `email`. Returns what happened (for the audit log only:
    the HTTP response is the same in every case, so it cannot reveal existing accounts)."""
    s = get_settings()
    if db.scalar(select(User.id).where(User.email == email)):
        # Tell the owner instead of the requester; they may simply have forgotten.
        enqueue(db, email, "register_exists", locale,
                link=f"{s.public_base_url}/forgot-password")
        return "exists"
    code = f"{secrets.randbelow(10**6):06d}"
    db.execute(delete(Registration).where(Registration.email == email))
    row = Registration(
        id=uuid.uuid4(), email=email, display_name=display_name, locale=locale,
        attempts=0, expires_at=utcnow() + timedelta(minutes=s.registration_ttl_minutes),
        code_hash="",
    )
    row.code_hash = _hash(row.id, code)
    db.add(row)
    db.flush()
    enqueue(db, email, "register_code", locale, code=code,
            minutes=s.registration_ttl_minutes)
    return "sent"


def check_code(db: Session, email: str, code: str) -> Registration:
    """Count an attempt and return the pending registration if `code` matches.
    The caller must commit even on failure so the attempt counter sticks."""
    row = db.scalar(
        select(Registration)
        .where(Registration.email == email, Registration.expires_at > utcnow())
        .with_for_update()
    )
    if row is None:
        raise RegistrationError("invalid_code")
    row.attempts += 1
    if row.attempts > get_settings().email_otp_max_attempts:
        db.delete(row)
        raise RegistrationError("invalid_code")
    code = code.strip().replace(" ", "")
    if not constant_time_eq(_hash(row.id, code), row.code_hash):
        raise RegistrationError("invalid_code")
    return row


def create_user(db: Session, row: Registration) -> User:
    if db.scalar(select(User.id).where(User.email == row.email)):
        db.delete(row)
        raise RegistrationError("email_taken")
    user = User(
        email=row.email, display_name=row.display_name, role="user", status="active",
        locale=row.locale, mfa_required=False,
    )
    db.add(user)
    db.delete(row)
    db.flush()
    return user


def purge_expired(db: Session) -> None:
    db.execute(delete(Registration).where(Registration.expires_at < utcnow()))
