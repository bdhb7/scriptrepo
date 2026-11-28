"""Public approval workflow.

- Making a script public, or changing a public script, creates a pending request for a
  specific version. Until another admin approves it, the raw endpoint keeps serving the
  previously approved version (or nothing, for a first publication).
- The approver must be an admin other than the requester and the version's author,
  unless ALLOW_SELF_APPROVAL is set.
- Versions with secret-scanner findings can never become public.
"""

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import ApprovalRequest, Script, ScriptVersion, User
from app.models.base import utcnow
from app.services import alerts
from app.services import scripts as script_svc
from app.services.users import InvariantError


def pending_for(db: Session, script: Script) -> ApprovalRequest | None:
    return db.scalar(select(ApprovalRequest).where(
        ApprovalRequest.script_id == script.id, ApprovalRequest.status == "pending"
    ))


def _supersede(db: Session, script: Script) -> None:
    db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.script_id == script.id, ApprovalRequest.status == "pending")
        .values(status="superseded", decided_at=utcnow())
    )


def _notify_admins(db: Session, script: Script, req: ApprovalRequest, actor: User) -> None:
    alerts.notify_admins(
        db, "approval_needed",
        f"Script: {script.name} (/{script.slug})\nVersion: v{req.version} ({req.kind})\n"
        f"Requested by: {actor.email}\nReview it in Admin > Approvals.",
        exclude=actor,
    )


def request(db: Session, actor: User, script: Script) -> ApprovalRequest:
    """Ask for the current version to become the public one."""
    if not script_svc.public_enabled(db):
        raise InvariantError("public_disabled")
    if script.public_version == script.current_version:
        raise InvariantError("already_public")
    head = script_svc.current(db, script)
    if head.secret_findings:
        raise InvariantError("secrets_in_public_script")
    existing = pending_for(db, script)
    if existing is not None and existing.version == script.current_version:
        return existing
    _supersede(db, script)
    req = ApprovalRequest(
        script_id=script.id, version=script.current_version,
        kind="publish" if script.public_version is None else "update",
        requested_by=actor.id, status="pending",
    )
    db.add(req)
    db.flush()
    _notify_admins(db, script, req, actor)
    return req


def after_new_version(db: Session, actor: User, script: Script) -> ApprovalRequest | None:
    """A public script got a new version: queue it for review automatically."""
    if script.public_version is None:
        # Not public yet: a pending first publication now points at an outdated version.
        if pending_for(db, script) is not None:
            _supersede(db, script)
        return None
    return request(db, actor, script)


def _check_approver(approver: User, req: ApprovalRequest, version: ScriptVersion) -> None:
    if not approver.is_admin:
        raise InvariantError("forbidden")
    if get_settings().allow_self_approval:
        return
    if approver.id in (req.requested_by, version.created_by):
        raise InvariantError("self_approval_forbidden")


def approve(db: Session, approver: User, req: ApprovalRequest) -> Script:
    if req.status != "pending":
        raise InvariantError("not_pending")
    script = script_svc.get_for_update(db, req.script_id)
    if script is None or script.deleted_at is not None:
        raise InvariantError("not_found")
    version = script_svc.get_version(db, script, req.version)
    if version is None:
        raise InvariantError("version_not_found")
    _check_approver(approver, req, version)
    if version.secret_findings:
        raise InvariantError("secrets_in_public_script")
    if not script_svc.public_enabled(db):
        raise InvariantError("public_disabled")
    now = utcnow()
    version.approved_at = now
    version.approved_by = approver.id
    script.public_version = version.version
    script.visibility = "public"
    req.status, req.decided_by, req.decided_at = "approved", approver.id, now
    db.flush()
    alerts.notify_admins(
        db, "public_changed",
        f"Script: {script.name} (/{script.slug})\nNow public: v{version.version}\n"
        f"SHA-256: {version.sha256}\nApproved by: {approver.email}",
    )
    _notify_requester(db, req, script, approver, approved=True)
    return script


def reject(db: Session, approver: User, req: ApprovalRequest, note: str) -> None:
    if req.status != "pending":
        raise InvariantError("not_pending")
    if not approver.is_admin:
        raise InvariantError("forbidden")
    req.status, req.decided_by, req.decided_at, req.note = "rejected", approver.id, utcnow(), note
    script = db.get(Script, req.script_id)
    if script is not None:
        _notify_requester(db, req, script, approver, approved=False)


def cancel(db: Session, req: ApprovalRequest) -> None:
    if req.status != "pending":
        raise InvariantError("not_pending")
    req.status, req.decided_at = "cancelled", utcnow()


def unpublish(db: Session, script: Script) -> None:
    """Back to private immediately (no approval needed to reduce exposure)."""
    _supersede(db, script)
    script.public_version = None
    script.visibility = "private"


def _notify_requester(
    db: Session, req: ApprovalRequest, script: Script, approver: User, *, approved: bool
) -> None:
    requester = req.requester
    if requester is None or requester.id == approver.id or requester.status != "active":
        return
    alerts.notify_user(
        db, requester, "approval_decided", script=script.name, version=req.version,
        actor=approver.email,
        decision_vi="được duyệt" if approved else "bị từ chối",
        decision_en="approved" if approved else "rejected",
        note=f"\n{req.note}" if req.note else "",
    )
