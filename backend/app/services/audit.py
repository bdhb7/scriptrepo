"""Append-only, hash-chained audit log."""

import hashlib
import json
from datetime import UTC
from typing import Any

from fastapi import Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditLog, User
from app.models.base import utcnow
from app.security.client_ip import client_ip

GENESIS = "0" * 64
# Serialises writers so the hash chain stays linear.
_LOCK_KEY = 7_246_001


def _digest(prev_hash: str, row: dict[str, Any]) -> str:
    payload = json.dumps(row, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash}|{payload}".encode()).hexdigest()


def _row_fields(entry: AuditLog) -> dict[str, Any]:
    return {
        "ts": entry.ts.astimezone(UTC).isoformat(),
        "actor_id": str(entry.actor_id) if entry.actor_id else None,
        "actor_email": entry.actor_email,
        "action": entry.action,
        "success": entry.success,
        "target_type": entry.target_type,
        "target_id": entry.target_id,
        "ip": entry.ip,
        "metadata": entry.meta,
    }


def record(
    db: Session,
    action: str,
    *,
    actor: User | None = None,
    actor_email: str | None = None,
    request: Request | None = None,
    target_type: str | None = None,
    target_id: object | None = None,
    success: bool = True,
    meta: dict[str, Any] | None = None,
) -> AuditLog:
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    prev = db.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)) or GENESIS
    entry = AuditLog(
        ts=utcnow(),
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else actor_email,
        action=action,
        success=success,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        ip=client_ip(request) if request else None,
        user_agent=(request.headers.get("user-agent") or "")[:400] if request else None,
        meta=meta or {},
        prev_hash=prev,
    )
    entry.hash = _digest(prev, _row_fields(entry))
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (ok, first_bad_id)."""
    prev = GENESIS
    for entry in db.scalars(select(AuditLog).order_by(AuditLog.id)).yield_per(1000):
        if entry.prev_hash != prev or entry.hash != _digest(prev, _row_fields(entry)):
            return False, entry.id
        prev = entry.hash
    return True, None
