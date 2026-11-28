"""Admin review queue for public scripts. Deciding requires sudo, like every admin
mutation; the approver must differ from the requester and the version author."""

import uuid
from typing import Literal

from fastapi import APIRouter, Request
from sqlalchemy import select

from app.api.deps import DB, AdminUser, SudoSession
from app.api.errors import ApiError
from app.api.scripts import approval_brief, domain_errors, summary
from app.models import ApprovalRequest, Script
from app.schemas import ApprovalOut, RejectIn, UserBriefOut
from app.services import approvals, audit
from app.services import scripts as svc

router = APIRouter(prefix="/api/admin/approvals", tags=["admin"])


def _out(db: DB, req: ApprovalRequest) -> ApprovalOut:
    script = db.get(Script, req.script_id)
    assert script is not None
    v = svc.get_version(db, script, req.version)
    brief = approval_brief(req)
    assert brief is not None
    return ApprovalOut(
        **brief.model_dump(), script=summary(script),
        decided_by=UserBriefOut.model_validate(req.decider) if req.decider else None,
        decided_at=req.decided_at, note=req.note,
        sha256=v.sha256 if v else None,
        secret_findings=v.secret_findings if v else [],
    )


@router.get("")
def list_approvals(
    db: DB, admin: AdminUser,
    status: Literal["pending", "approved", "rejected", "cancelled", "superseded", "all"]
    = "pending",
) -> list[ApprovalOut]:
    stmt = select(ApprovalRequest).order_by(ApprovalRequest.requested_at.desc()).limit(200)
    if status != "all":
        stmt = stmt.where(ApprovalRequest.status == status)
    return [_out(db, r) for r in db.scalars(stmt)]


def _get(db: DB, request_id: uuid.UUID) -> ApprovalRequest:
    req = db.get(ApprovalRequest, request_id)
    if req is None:
        raise ApiError(404, "not_found")
    return req


@router.post("/{request_id}/approve")
def approve(
    request_id: uuid.UUID, request: Request, db: DB, admin: AdminUser, _: SudoSession
) -> ApprovalOut:
    req = _get(db, request_id)
    script = domain_errors(lambda: approvals.approve(db, admin, req))
    audit.record(db, "script.approved", actor=admin, request=request, target_type="script",
                 target_id=script.id, meta={"version": req.version, "kind": req.kind})
    audit.record(db, "script.visibility_changed", actor=admin, request=request,
                 target_type="script", target_id=script.id,
                 meta={"visibility": "public", "public_version": req.version})
    db.commit()
    return _out(db, req)


@router.post("/{request_id}/reject")
def reject(
    request_id: uuid.UUID, body: RejectIn, request: Request, db: DB, admin: AdminUser,
    _: SudoSession,
) -> ApprovalOut:
    req = _get(db, request_id)
    domain_errors(lambda: approvals.reject(db, admin, req, body.note))
    audit.record(db, "script.rejected", actor=admin, request=request, target_type="script",
                 target_id=req.script_id, meta={"version": req.version})
    db.commit()
    return _out(db, req)
