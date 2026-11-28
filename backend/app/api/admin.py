"""Admin panel API. Every route requires an admin from an allowed IP range;
every mutating route additionally requires sudo mode (recent re-authentication)."""

import csv
import io
import uuid
from datetime import datetime

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.auth import login_fail_key
from app.api.deps import DB, AdminUser, SudoSession
from app.api.errors import ApiError
from app.api.ratelimits import enforce
from app.config import get_settings
from app.email.sender import send_message
from app.email.templates import render
from app.models import AuditLog, User
from app.schemas import (
    AdminUserOut,
    AuditOut,
    Page,
    SettingsIn,
    TestEmailIn,
    UserCreateIn,
    UserUpdateIn,
)
from app.security import ratelimit
from app.security.sessions import revoke_user_sessions
from app.services import alerts, audit, mfa, settings_store
from app.services import scripts as script_svc
from app.services.users import (
    InvariantError,
    change_role,
    create_invited_user,
    disable_user,
    ensure_admin_removable,
    ensure_not_last_mfa_admin,
    send_invite,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _out(user: User) -> AdminUserOut:
    out = AdminUserOut.model_validate(user)
    s = get_settings()
    out.locked = (
        ratelimit.count(login_fail_key(user.email), s.login_lockout_minutes * 60)
        >= s.login_max_failures
    )
    return out


def _get_user(db: Session, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise ApiError(404, "not_found")
    return user


def _admin_created(db: Session, request: Request, admin: User, user: User) -> None:
    audit.record(db, "user.admin_created", actor=admin, request=request,
                 target_type="user", target_id=user.id)
    alerts.notify_admins(db, "admin_created",
                         f"Account: {user.email}\nBy: {admin.email}", exclude=admin)


def _require_mfa_now(db: Session, user: User) -> None:
    """MFA just became mandatory: sessions without a usable factor must log in again
    (and will be sent to enrolment)."""
    if not user.usable_mfa_methods:
        revoke_user_sessions(db, user.id, "mfa_required")


def _invariant(fn, *args) -> None:
    try:
        fn(*args)
    except InvariantError as exc:
        raise ApiError(409, exc.code) from exc


# --- users -----------------------------------------------------------------------


@router.get("/users")
def list_users(
    db: DB,
    admin: AdminUser,
    q: str | None = Query(default=None, max_length=100),
    role: str | None = Query(default=None, pattern="^(admin|user)$"),
    status: str | None = Query(default=None, pattern="^(invited|active|disabled)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> Page[AdminUserOut]:
    stmt = select(User)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(User.email.like(like), func.lower(User.display_name).like(like)))
    if role:
        stmt = stmt.where(User.role == role)
    if status:
        stmt = stmt.where(User.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(User.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return Page(items=[_out(u) for u in rows], total=total, page=page, page_size=page_size)


@router.post("/users", status_code=201)
def create_user(
    body: UserCreateIn, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> AdminUserOut:
    try:
        user = create_invited_user(db, body.email, body.display_name, body.role, body.locale)
    except InvariantError as exc:
        raise ApiError(409, exc.code) from exc
    audit.record(db, "user.invited", actor=admin, request=request, target_type="user",
                 target_id=user.id, meta={"email": user.email, "role": user.role})
    if user.role == "admin":
        _admin_created(db, request, admin, user)
    db.commit()
    return _out(user)


@router.get("/users/{user_id}")
def get_user(user_id: uuid.UUID, db: DB, admin: AdminUser) -> AdminUserOut:
    return _out(_get_user(db, user_id))


@router.patch("/users/{user_id}")
def update_user(
    user_id: uuid.UUID, body: UserUpdateIn, request: Request, db: DB, admin: AdminUser,
    _: SudoSession,
) -> AdminUserOut:
    user = _get_user(db, user_id)
    changes: dict[str, object] = {}
    if body.display_name is not None and body.display_name != user.display_name:
        user.display_name = body.display_name
        changes["display_name"] = body.display_name
    if body.role is not None and body.role != user.role:
        if user.id == admin.id:
            raise ApiError(409, "cannot_change_own_role")
        _invariant(change_role, db, user, body.role)
        changes["role"] = body.role
    if body.mfa_required is not None and body.mfa_required != user.mfa_required:
        if user.is_admin and not body.mfa_required:
            raise ApiError(409, "admin_requires_mfa")
        user.mfa_required = body.mfa_required
        changes["mfa_required"] = body.mfa_required
        if body.mfa_required:
            _require_mfa_now(db, user)
    if changes:
        audit.record(db, "user.updated", actor=admin, request=request, target_type="user",
                     target_id=user.id, meta=changes)
        if changes.get("role") == "admin":
            _admin_created(db, request, admin, user)
        db.commit()
    return _out(user)


@router.post("/users/{user_id}/disable")
def disable(
    user_id: uuid.UUID, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> AdminUserOut:
    user = _get_user(db, user_id)
    if user.id == admin.id:
        raise ApiError(409, "cannot_disable_self")
    if user.status != "disabled":
        _invariant(disable_user, db, user)
        audit.record(db, "user.disabled", actor=admin, request=request, target_type="user",
                     target_id=user.id)
        db.commit()
    return _out(user)


@router.post("/users/{user_id}/enable")
def enable(
    user_id: uuid.UUID, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> AdminUserOut:
    user = _get_user(db, user_id)
    if user.status == "disabled":
        user.status = "active" if user.password_hash else "invited"
        audit.record(db, "user.enabled", actor=admin, request=request, target_type="user",
                     target_id=user.id)
        db.commit()
    return _out(user)


@router.post("/users/{user_id}/resend-invite", status_code=204)
def resend_invite(
    user_id: uuid.UUID, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> None:
    user = _get_user(db, user_id)
    if user.status != "invited":
        raise ApiError(409, "not_invited")
    enforce(f"resend-invite:{user.id}", 5, 3600)
    send_invite(db, user)
    audit.record(db, "user.invite_resent", actor=admin, request=request, target_type="user",
                 target_id=user.id)
    db.commit()


@router.post("/users/{user_id}/unlock")
def unlock(
    user_id: uuid.UUID, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> AdminUserOut:
    user = _get_user(db, user_id)
    ratelimit.reset(login_fail_key(user.email))
    audit.record(db, "user.unlocked", actor=admin, request=request, target_type="user",
                 target_id=user.id)
    db.commit()
    return _out(user)


@router.post("/users/{user_id}/reset-mfa")
def reset_mfa(
    user_id: uuid.UUID, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> AdminUserOut:
    """For users who lost their authenticator. They must enrol again at next login if
    2FA is mandatory for them."""
    user = _get_user(db, user_id)
    if user.id == admin.id:
        raise ApiError(409, "cannot_reset_own_mfa")
    if not user.mfa_methods:
        return _out(user)
    _invariant(ensure_not_last_mfa_admin, db, user)
    removed = mfa.reset_all(db, user)
    revoke_user_sessions(db, user.id, "mfa_reset")
    audit.record(db, "mfa.reset", actor=admin, request=request, target_type="user",
                 target_id=user.id, meta={"methods": removed})
    label = ", ".join(removed)
    alerts.notify_user(db, user, "mfa_disabled", request, method=label, actor=admin.email)
    alerts.notify_admins(db, "mfa_disabled",
                         f"Account: {user.email}\nMethods: {label}\nBy: {admin.email}",
                         exclude=admin)
    db.commit()
    return _out(user)


@router.delete("/users/{user_id}", status_code=204)
def delete_user(
    user_id: uuid.UUID,
    request: Request,
    db: DB,
    admin: AdminUser,
    _: SudoSession,
    transfer_to: uuid.UUID | None = None,
) -> None:
    user = _get_user(db, user_id)
    if user.id == admin.id:
        raise ApiError(409, "cannot_delete_self")
    _invariant(ensure_admin_removable, db, user)
    owned = script_svc.owned_count(db, user.id)
    moved = 0
    if owned and transfer_to is None:
        raise ApiError(409, "scripts_need_transfer", count=owned)
    if transfer_to is not None:
        target = _get_user(db, transfer_to)
        if target.status != "active" or target.id == user.id:
            raise ApiError(409, "invalid_transfer_target")
        moved = script_svc.transfer_all(db, user.id, target.id)
    meta: dict = {"email": user.email}
    if moved:
        meta["scripts_transferred_to"] = target.email
        meta["scripts"] = moved
    audit.record(db, "user.deleted", actor=admin, request=request, target_type="user",
                 target_id=user.id, meta=meta)
    db.delete(user)
    db.commit()


# --- settings --------------------------------------------------------------------


@router.get("/settings")
def get_settings_(db: DB, admin: AdminUser) -> dict:
    return settings_store.get_all(db)


@router.put("/settings")
def put_settings(
    body: SettingsIn, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> dict:
    changes = body.model_dump(exclude_none=True)
    enforce_now = changes.get("enforce_mfa_all") and not settings_store.get(db, "enforce_mfa_all")
    for key, value in changes.items():
        settings_store.put(db, key, value, admin.id)
    if enforce_now:
        for user in db.scalars(select(User).where(User.status == "active")):
            if user.id != admin.id:
                _require_mfa_now(db, user)
    if changes:
        audit.record(db, "settings.updated", actor=admin, request=request, meta=changes)
        db.commit()
    return settings_store.get_all(db)


@router.post("/settings/test-email")
def test_email(
    body: TestEmailIn, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> dict:
    enforce(f"test-email:{admin.id}", 5, 600)
    subject, text_body = render("test", admin.locale, actor=admin.email)
    try:
        send_message(body.to, subject, text_body)
        ok, error = True, None
    except Exception as exc:  # noqa: BLE001 - report SMTP errors to the admin
        ok, error = False, f"{type(exc).__name__}: {exc}"[:300]
    audit.record(db, "settings.test_email", actor=admin, request=request, success=ok,
                 meta={"to": body.to})
    db.commit()
    return {"ok": ok, "error": error}


# --- audit log -------------------------------------------------------------------


def _audit_query(
    action: str | None, actor: str | None, success: bool | None,
    since: datetime | None, until: datetime | None,
):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.like(f"{action}%"))
    if actor:
        stmt = stmt.where(AuditLog.actor_email.like(f"%{actor.lower()}%"))
    if success is not None:
        stmt = stmt.where(AuditLog.success.is_(success))
    if since:
        stmt = stmt.where(AuditLog.ts >= since)
    if until:
        stmt = stmt.where(AuditLog.ts < until)
    return stmt


@router.get("/audit/actions")
def audit_actions(db: DB, admin: AdminUser) -> list[str]:
    """Distinct action names, for the filter dropdown."""
    return list(db.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action)))


@router.get("/audit")
def list_audit(
    db: DB,
    admin: AdminUser,
    action: str | None = Query(default=None, max_length=64),
    actor: str | None = Query(default=None, max_length=254),
    success: bool | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
) -> Page[AuditOut]:
    stmt = _audit_query(action, actor, success, since, until)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.id.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return Page(items=[AuditOut.model_validate(r) for r in rows], total=total, page=page,
                page_size=page_size)


def _csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    # Prevent CSV/formula injection when opened in Excel.
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


@router.get("/audit.csv")
def export_audit(
    request: Request,
    db: DB,
    admin: AdminUser,
    _: SudoSession,
    action: str | None = Query(default=None, max_length=64),
    actor: str | None = Query(default=None, max_length=254),
    success: bool | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> StreamingResponse:
    stmt = _audit_query(action, actor, success, since, until).order_by(AuditLog.id)
    rows = db.scalars(stmt.limit(100_000)).all()
    audit.record(db, "audit.exported", actor=admin, request=request, meta={"rows": len(rows)})
    db.commit()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "ts", "actor_email", "action", "success", "target_type",
                     "target_id", "ip", "metadata", "hash"])
    for r in rows:
        writer.writerow([_csv_cell(v) for v in (
            r.id, r.ts.isoformat(), r.actor_email, r.action, r.success, r.target_type,
            r.target_id, r.ip, r.meta, r.hash,
        )])
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="audit-log.csv"'},
    )
