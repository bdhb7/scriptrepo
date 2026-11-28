"""Script CRUD, versions, diff, rollback, transfer, search.

Callers are a browser session or a personal API token (scripts:read / scripts:write).
Access levels come from services.scripts.access(): manage > edit > view > public.
Admin actions on other people's scripts, deletion and transfer need sudo, which API
tokens never have.
"""

import uuid
from typing import Literal

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy import func, select

from app.api.deps import DB, Actor, ReadActor, WriteActor
from app.api.errors import ApiError
from app.api.ratelimits import enforce
from app.models import Script, ScriptShare, ScriptVersion, User
from app.schemas import (
    ApprovalBriefOut,
    DiffOut,
    Page,
    RollbackIn,
    ScriptCreateIn,
    ScriptOut,
    ScriptSummaryOut,
    ScriptUpdateIn,
    TagCount,
    TransferIn,
    UserBriefOut,
    VersionMetaOut,
    VersionOut,
)
from app.services import approvals, audit
from app.services import scripts as svc
from app.services.script_content import EXTENSIONS, ContentError, served_bytes
from app.services.users import InvariantError

router = APIRouter(prefix="/api/scripts", tags=["scripts"])


def summary(script: Script, level: str | None = None) -> ScriptSummaryOut:
    # Public-only viewers must not learn about unapproved versions.
    public_only = level == "public"
    return ScriptSummaryOut(
        id=script.id, name=script.name, slug=script.slug, language=script.language,
        tags=script.tags, visibility=script.visibility,
        current_version=script.public_version if public_only else script.current_version,
        public_version=script.public_version,
        owner=UserBriefOut.model_validate(script.owner),
        created_at=script.created_at, updated_at=script.updated_at,
    )


def version_meta(v: ScriptVersion) -> dict:
    return {
        "version": v.version, "sha256": v.sha256, "size_bytes": v.size_bytes,
        "language": v.language, "bom": v.bom, "message": v.message,
        "author": UserBriefOut.model_validate(v.author) if v.author else None,
        "created_at": v.created_at, "secret_findings": v.secret_findings,
        "approved_at": v.approved_at,
    }


def approval_brief(req) -> ApprovalBriefOut | None:
    if req is None:
        return None
    return ApprovalBriefOut(
        id=req.id, version=req.version, kind=req.kind, status=req.status,
        requested_by=UserBriefOut.model_validate(req.requester) if req.requester else None,
        requested_at=req.requested_at,
    )


def _out(
    db: DB, user: User, script: Script, saved: ScriptVersion | None = None
) -> ScriptOut:
    level = svc.access(db, user, script)
    assert level is not None
    if level == "public":
        head = svc.get_version(db, script, script.public_version or 0)
        assert head is not None
    else:
        head = svc.current(db, script)
    return ScriptOut(
        **summary(script, level).model_dump(),
        description=script.description, bom=script.bom,
        access=level, can_edit=svc.at_least(level, "edit"),
        can_manage=level == "manage",
        pending_approval=approval_brief(approvals.pending_for(db, script))
        if level != "public" else None,
        head=VersionOut(**version_meta(head), content=head.content),
        saved_version=saved.version if saved else None,
    )


def load(
    db: DB, actor: Actor, script_id: uuid.UUID, *, needed: str = "public", lock: bool = False
) -> tuple[Script, str]:
    """Load a script the actor may access at `needed` level, else 404/403."""
    user = actor.user
    script = svc.get_for_update(db, script_id) if lock else db.get(Script, script_id)
    level = svc.access(db, user, script) if script is not None else None
    # Same 404 for "missing" and "no access at all": no existence oracle.
    if script is None or level is None:
        raise ApiError(404, "not_found")
    if not svc.at_least(level, needed):
        raise ApiError(404 if level == "public" else 403,
                       "not_found" if level == "public" else "forbidden")
    if needed != "public" and needed != "view" and svc.admin_override(db, user, script) \
            and not actor.sudo:
        raise ApiError(403, "sudo_required")
    return script, level


def require_sudo(actor: Actor) -> None:
    if not actor.sudo:
        raise ApiError(403, "sudo_required")


def domain_errors(fn):
    try:
        return fn()
    except ContentError as exc:
        raise ApiError(422, exc.code) from exc
    except InvariantError as exc:
        raise ApiError(409, exc.code) from exc


def _audit_secrets(db: DB, request: Request, user: User, script: Script, findings: list) -> None:
    if findings:
        audit.record(db, "script.secrets_detected", actor=user, request=request,
                     target_type="script", target_id=script.id,
                     meta={"rules": sorted({f["rule"] for f in findings}),
                           "count": len(findings)})


def _queue_review(db: DB, request: Request, user: User, script: Script) -> None:
    """New version of a public script: it needs approval before it is served."""
    req = domain_errors(lambda: approvals.after_new_version(db, user, script))
    if req is not None:
        audit.record(db, "script.approval_requested", actor=user, request=request,
                     target_type="script", target_id=script.id,
                     meta={"version": req.version, "kind": req.kind})


# --- list / search -----------------------------------------------------------------


@router.get("")
def list_scripts(
    db: DB,
    actor: ReadActor,
    q: str | None = Query(default=None, max_length=200),
    language: str | None = Query(
        default=None, pattern="^(bash|sh|powershell|python|batch|other)$"),
    tag: str | None = Query(default=None, max_length=32),
    owner: uuid.UUID | None = None,
    visibility: str | None = Query(default=None, pattern="^(private|public)$"),
    scope: Literal["all", "mine", "shared"] = "all",
    sort: Literal["relevance", "updated", "name"] = "relevance",
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> Page[ScriptSummaryOut]:
    user = actor.user
    stmt, rank = svc.search_query(
        user, q=q, language=language, tag=tag,
        owner_id=user.id if scope == "mine" else owner, visibility=visibility,
        include_public=svc.public_enabled(db), shared_with_me=scope == "shared",
    )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    if sort == "name":
        order = [Script.name, Script.id]
    elif sort == "relevance" and rank is not None:
        order = [rank.desc(), Script.updated_at.desc()]
    else:
        order = [Script.updated_at.desc(), Script.id]
    rows = list(db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)))
    shared = set(db.scalars(select(ScriptShare.script_id).where(
        ScriptShare.user_id == user.id, ScriptShare.script_id.in_([s.id for s in rows])
    ))) if rows else set()

    def level(s: Script) -> str:
        return "manage" if user.is_admin or s.owner_id == user.id or s.id in shared \
            else "public"

    return Page(items=[summary(s, level(s)) for s in rows], total=total, page=page,
                page_size=page_size)


@router.get("/tags")
def list_tags(db: DB, actor: ReadActor) -> list[TagCount]:
    tag = func.unnest(Script.tags).label("tag")
    sub = select(tag).where(
        svc.visible_filter(actor.user, include_public=svc.public_enabled(db))
    ).subquery()
    rows = db.execute(
        select(sub.c.tag, func.count().label("n")).group_by(sub.c.tag)
        .order_by(func.count().desc(), sub.c.tag).limit(200)
    )
    return [TagCount(tag=t, count=n) for t, n in rows]


@router.get("/by-slug/{slug}")
def get_by_slug(slug: str, db: DB, actor: ReadActor) -> ScriptOut:
    script = svc.resolve_slug(db, slug)
    if script is None or svc.access(db, actor.user, script) is None:
        raise ApiError(404, "not_found")
    return _out(db, actor.user, script)  # caller redirects if slug != script.slug


# --- CRUD --------------------------------------------------------------------------


@router.post("", status_code=201)
def create_script(body: ScriptCreateIn, request: Request, db: DB, actor: WriteActor) -> ScriptOut:
    user = actor.user
    enforce(f"script-write:{user.id}", 120, 3600)
    result = domain_errors(lambda: svc.create(
        db, user, name=body.name, slug=body.slug, description=body.description,
        language=body.language, tags=body.tags, content=body.content, bom=body.bom,
        message=body.message,
    ))
    script = result.script
    audit.record(db, "script.created", actor=user, request=request, target_type="script",
                 target_id=script.id, meta={"slug": script.slug, "version": 1})
    _audit_secrets(db, request, user, script, result.findings)
    db.commit()
    return _out(db, user, script, result.version)


@router.get("/{script_id}")
def get_script(script_id: uuid.UUID, db: DB, actor: ReadActor) -> ScriptOut:
    script, _ = load(db, actor, script_id)
    return _out(db, actor.user, script)


@router.patch("/{script_id}")
def update_script(
    script_id: uuid.UUID, body: ScriptUpdateIn, request: Request, db: DB, actor: WriteActor
) -> ScriptOut:
    user = actor.user
    enforce(f"script-write:{user.id}", 120, 3600)
    script, level = load(db, actor, script_id, needed="edit", lock=True)
    fields = body.model_dump(exclude_none=True,
                             exclude={"content", "message", "base_version"})
    if "slug" in fields and fields["slug"] != script.slug and level != "manage":
        raise ApiError(403, "forbidden")  # renaming breaks one-liners: owner/admin only
    changed = sorted(k for k, v in fields.items() if getattr(script, k) != v)
    old_slug = script.slug
    result = domain_errors(lambda: svc.update(
        db, user, script, base_version=body.base_version, content=body.content,
        message=body.message, **fields,
    ))
    if changed or result.version:
        meta: dict = {"fields": changed}
        if result.version:
            meta["version"] = result.version.version
        if script.slug != old_slug:
            meta["slug"] = {"old": old_slug, "new": script.slug}
        audit.record(db, "script.updated", actor=user, request=request,
                     target_type="script", target_id=script.id, meta=meta)
        _audit_secrets(db, request, user, script, result.findings)
    if result.version:
        _queue_review(db, request, user, script)
    db.commit()
    return _out(db, user, script, result.version)


@router.delete("/{script_id}", status_code=204)
def delete_script(script_id: uuid.UUID, request: Request, db: DB, actor: WriteActor) -> None:
    script, _ = load(db, actor, script_id, needed="manage")
    require_sudo(actor)
    svc.soft_delete(script)
    approvals.unpublish(db, script)
    audit.record(db, "script.deleted", actor=actor.user, request=request,
                 target_type="script", target_id=script.id, meta={"slug": script.slug})
    db.commit()


@router.post("/{script_id}/transfer")
def transfer_script(
    script_id: uuid.UUID, body: TransferIn, request: Request, db: DB, actor: WriteActor
) -> ScriptSummaryOut:
    script, _ = load(db, actor, script_id, needed="manage")
    require_sudo(actor)
    target = db.get(User, body.new_owner_id)
    if target is None:
        raise ApiError(404, "not_found")
    old_owner = script.owner.email
    domain_errors(lambda: svc.transfer(db, script, target))
    # The new owner no longer needs a share.
    db.query(ScriptShare).filter(ScriptShare.script_id == script.id,
                                 ScriptShare.user_id == target.id).delete()
    audit.record(db, "script.transferred", actor=actor.user, request=request,
                 target_type="script", target_id=script.id,
                 meta={"from": old_owner, "to": target.email})
    db.commit()
    # Summary only: after the transfer the caller may no longer have access.
    return summary(script)


# --- versions ----------------------------------------------------------------------


@router.get("/{script_id}/versions")
def list_versions(script_id: uuid.UUID, db: DB, actor: ReadActor) -> list[VersionMetaOut]:
    script, _ = load(db, actor, script_id, needed="view")
    rows = db.scalars(select(ScriptVersion).where(ScriptVersion.script_id == script.id)
                      .order_by(ScriptVersion.version.desc()))
    return [VersionMetaOut(**version_meta(v)) for v in rows]


def _version(db: DB, script: Script, version: int, level: str) -> ScriptVersion:
    if level == "public" and version != script.public_version:
        raise ApiError(404, "not_found")
    v = svc.get_version(db, script, version)
    if v is None:
        raise ApiError(404, "not_found")
    return v


@router.get("/{script_id}/versions/{version}")
def get_version(script_id: uuid.UUID, version: int, db: DB, actor: ReadActor) -> VersionOut:
    script, level = load(db, actor, script_id)
    v = _version(db, script, version, level)
    return VersionOut(**version_meta(v), content=v.content)


@router.get("/{script_id}/versions/{version}/download")
def download_version(script_id: uuid.UUID, version: int, db: DB, actor: ReadActor) -> Response:
    script, level = load(db, actor, script_id)
    return download_response(script, _version(db, script, version, level))


def download_response(script: Script, v: ScriptVersion) -> Response:
    filename = f"{script.slug}{EXTENSIONS[v.language]}"
    return Response(
        content=served_bytes(v.content, v.bom),
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Script-SHA256": v.sha256,
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{script_id}/diff")
def diff_versions(
    script_id: uuid.UUID, db: DB, actor: ReadActor,
    from_: int = Query(alias="from", ge=1), to: int = Query(ge=1),
) -> DiffOut:
    script, level = load(db, actor, script_id, needed="view")
    a, b = _version(db, script, from_, level), _version(db, script, to, level)
    return DiffOut(from_version=a.version, to_version=b.version, from_sha256=a.sha256,
                   to_sha256=b.sha256, **svc.unified_diff(a, b))


@router.post("/{script_id}/rollback")
def rollback_script(
    script_id: uuid.UUID, body: RollbackIn, request: Request, db: DB, actor: WriteActor
) -> ScriptOut:
    user = actor.user
    script, _ = load(db, actor, script_id, needed="edit", lock=True)
    result = domain_errors(lambda: svc.rollback(db, user, script, body.version,
                                                body.base_version))
    audit.record(db, "script.rolled_back", actor=user, request=request, target_type="script",
                 target_id=script.id,
                 meta={"to": body.version, "version": script.current_version})
    _audit_secrets(db, request, user, script, result.findings)
    _queue_review(db, request, user, script)
    db.commit()
    return _out(db, user, script, result.version)
