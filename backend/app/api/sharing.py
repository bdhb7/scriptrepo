"""Per-script sharing, share links and public visibility requests (owner/admin only,
browser sessions only)."""

import uuid

from fastapi import APIRouter, Request

from app.api.deps import DB, SessionActor
from app.api.errors import ApiError
from app.api.ratelimits import enforce
from app.api.scripts import approval_brief, domain_errors, load
from app.config import get_settings
from app.models import ScriptShare, User
from app.schemas import (
    ApprovalBriefOut,
    ShareIn,
    ShareLinkCreatedOut,
    ShareLinkIn,
    ShareLinkOut,
    ShareOut,
    UserBriefOut,
)
from app.services import approvals, audit, sharing

router = APIRouter(prefix="/api/scripts/{script_id}", tags=["sharing"])


def _share_out(share: ScriptShare) -> ShareOut:
    return ShareOut(user=UserBriefOut.model_validate(share.user),
                    permission=share.permission, created_at=share.created_at)


# --- user shares -------------------------------------------------------------------


@router.get("/shares")
def list_shares(script_id: uuid.UUID, db: DB, actor: SessionActor) -> list[ShareOut]:
    script, _ = load(db, actor, script_id, needed="view")
    return [_share_out(s) for s in sharing.list_shares(db, script)]


@router.put("/shares")
def put_share(
    script_id: uuid.UUID, body: ShareIn, request: Request, db: DB, actor: SessionActor
) -> ShareOut:
    script, _ = load(db, actor, script_id, needed="manage")
    target = db.get(User, body.user_id)
    if target is None:
        raise ApiError(404, "not_found")
    share, created = domain_errors(
        lambda: sharing.set_share(db, actor.user, script, target, body.permission))
    audit.record(db, "script.shared" if created else "script.share_changed", actor=actor.user,
                 request=request, target_type="script", target_id=script.id,
                 meta={"user": target.email, "permission": body.permission})
    db.commit()
    return _share_out(share)


@router.delete("/shares/{user_id}", status_code=204)
def delete_share(
    script_id: uuid.UUID, user_id: uuid.UUID, request: Request, db: DB, actor: SessionActor
) -> None:
    script, _ = load(db, actor, script_id, needed="manage")
    share = next((s for s in sharing.list_shares(db, script) if s.user_id == user_id), None)
    if share is None:
        raise ApiError(404, "not_found")
    email = share.user.email
    db.delete(share)
    audit.record(db, "script.unshared", actor=actor.user, request=request,
                 target_type="script", target_id=script.id, meta={"user": email})
    db.commit()


# --- share links -------------------------------------------------------------------


@router.get("/links")
def list_links(script_id: uuid.UUID, db: DB, actor: SessionActor) -> list[ShareLinkOut]:
    script, _ = load(db, actor, script_id, needed="manage")
    return [ShareLinkOut.model_validate(x) for x in sharing.list_links(db, script)]


@router.post("/links", status_code=201)
def create_link(
    script_id: uuid.UUID, body: ShareLinkIn, request: Request, db: DB, actor: SessionActor
) -> ShareLinkCreatedOut:
    s = get_settings()
    script, _ = load(db, actor, script_id, needed="manage")
    enforce(f"share-link:{actor.user.id}", 30, 3600)
    link, token = domain_errors(
        lambda: sharing.create_link(db, actor.user, script, label=body.label, days=body.days))
    audit.record(db, "share_link.created", actor=actor.user, request=request,
                 target_type="script", target_id=script.id,
                 meta={"link": str(link.id), "expires_at": link.expires_at.isoformat()})
    db.commit()
    return ShareLinkCreatedOut(
        **ShareLinkOut.model_validate(link).model_dump(), token=token,
        raw_url=f"{s.raw_base_url}/r/{script.slug}?t={token}",
        # Fragment: never sent to the server, so it stays out of proxy logs.
        web_url=f"{s.public_base_url}/l/{script.slug}#t={token}",
    )


@router.delete("/links/{link_id}", status_code=204)
def revoke_link(
    script_id: uuid.UUID, link_id: uuid.UUID, request: Request, db: DB, actor: SessionActor
) -> None:
    script, _ = load(db, actor, script_id, needed="manage")
    link = sharing.revoke_link(db, script, link_id)
    if link is None:
        raise ApiError(404, "not_found")
    audit.record(db, "share_link.revoked", actor=actor.user, request=request,
                 target_type="script", target_id=script.id, meta={"link": str(link.id)})
    db.commit()


# --- public visibility -------------------------------------------------------------


@router.post("/publish")
def request_publish(
    script_id: uuid.UUID, request: Request, db: DB, actor: SessionActor
) -> ApprovalBriefOut:
    script, _ = load(db, actor, script_id, needed="manage", lock=True)
    req = domain_errors(lambda: approvals.request(db, actor.user, script))
    audit.record(db, "script.approval_requested", actor=actor.user, request=request,
                 target_type="script", target_id=script.id,
                 meta={"version": req.version, "kind": req.kind})
    db.commit()
    out = approval_brief(req)
    assert out is not None
    return out


@router.post("/unpublish", status_code=204)
def unpublish(script_id: uuid.UUID, request: Request, db: DB, actor: SessionActor) -> None:
    script, _ = load(db, actor, script_id, needed="manage", lock=True)
    was_public = script.public_version
    approvals.unpublish(db, script)
    audit.record(db, "script.visibility_changed", actor=actor.user, request=request,
                 target_type="script", target_id=script.id,
                 meta={"visibility": "private", "was_public_version": was_public})
    db.commit()


@router.post("/approval/cancel", status_code=204)
def cancel_approval(script_id: uuid.UUID, request: Request, db: DB, actor: SessionActor) -> None:
    script, _ = load(db, actor, script_id, needed="manage")
    req = approvals.pending_for(db, script)
    if req is None:
        raise ApiError(404, "not_found")
    approvals.cancel(db, req)
    audit.record(db, "script.approval_cancelled", actor=actor.user, request=request,
                 target_type="script", target_id=script.id, meta={"version": req.version})
    db.commit()
