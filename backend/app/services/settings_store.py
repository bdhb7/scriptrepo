"""Runtime settings editable from the admin panel (stored in system_settings)."""

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import SystemSetting

DEFAULTS: dict[str, Any] = {
    "public_scripts_enabled": True,
    "enforce_mfa_all": False,
    # Versions kept per script; older never-public versions are pruned. 0 = keep all.
    "version_retention": 100,
    # Self-service sign-up with an emailed code. Off by default: accounts are invited.
    "self_registration_enabled": False,
    # Allowed email domains for self-registration (lower-case); empty = any domain.
    "self_registration_domains": [],
}


def get_all(db: Session) -> dict[str, Any]:
    values = dict(DEFAULTS)
    for row in db.query(SystemSetting).filter(SystemSetting.key.in_(DEFAULTS)):
        values[row.key] = row.value
    return values


def get(db: Session, key: str) -> Any:
    row = db.get(SystemSetting, key)
    return row.value if row else DEFAULTS[key]


def put(db: Session, key: str, value: Any, actor_id: uuid.UUID | None) -> None:
    if key not in DEFAULTS:
        raise KeyError(key)
    row = db.get(SystemSetting, key)
    if row is None:
        db.add(SystemSetting(key=key, value=value, updated_by=actor_id))
    else:
        row.value = value
        row.updated_by = actor_id
