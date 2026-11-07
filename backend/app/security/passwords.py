import contextlib

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import PasswordHistory, User
from app.models.base import utcnow
from app.security import hibp

# argon2id, RFC 9106 "low memory" profile (t=3, m=64 MiB, p=4).
_hasher = PasswordHasher()
# Used to keep timing similar when the account does not exist.
_DUMMY_HASH = _hasher.hash("scriptrepo-dummy-password")

_COMMON = {
    "password1234", "123456789012", "qwertyuiop12", "administrator", "passw0rd1234",
    "matkhau12345", "welcome12345", "changeme1234", "letmein12345", "iloveyou1234",
}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    if not password_hash:
        with contextlib.suppress(VerificationError):
            _hasher.verify(_DUMMY_HASH, password)
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def policy_errors(password: str, email: str | None = None) -> list[str]:
    """Return a list of error codes; empty list means the password is acceptable.

    Follows NIST 800-63B / ASVS: length-based, no composition rules.
    """
    s = get_settings()
    errors: list[str] = []
    if len(password) < s.password_min_length:
        errors.append("password_too_short")
    if len(password) > s.password_max_length:
        errors.append("password_too_long")
    lowered = password.lower()
    if lowered in _COMMON or len(set(password)) < 4:
        errors.append("password_too_common")
    if email and (lowered == email.lower() or lowered == email.split("@")[0].lower()):
        errors.append("password_matches_email")
    return errors


def reused_recent_password(db: Session, user: User, password: str) -> bool:
    n = get_settings().password_history
    hashes = db.scalars(
        select(PasswordHistory.password_hash)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.created_at.desc())
        .limit(n)
    ).all()
    candidates = list(hashes)
    if user.password_hash and user.password_hash not in candidates:
        candidates.insert(0, user.password_hash)
    return any(verify_password(h, password) for h in candidates[:n])


def new_password_errors(db: Session, user: User, password: str) -> list[str]:
    """Everything a new password must pass: policy, breach corpus, recent history."""
    errors = policy_errors(password, user.email)
    if errors:
        return errors
    if hibp.is_breached(password):
        return ["password_breached"]
    if reused_recent_password(db, user, password):
        return ["password_reused"]
    return []


def set_password(db: Session, user: User, password: str) -> None:
    """Caller must have validated policy and history."""
    new_hash = hash_password(password)
    user.password_hash = new_hash
    user.password_changed_at = utcnow()
    db.add(PasswordHistory(user_id=user.id, password_hash=new_hash))
    db.flush()
    # Keep only the N most recent history entries.
    keep = get_settings().password_history
    old_ids = db.scalars(
        select(PasswordHistory.id)
        .where(PasswordHistory.user_id == user.id)
        .order_by(PasswordHistory.created_at.desc())
        .offset(keep)
    ).all()
    for old_id in old_ids:
        db.delete(db.get(PasswordHistory, old_id))
