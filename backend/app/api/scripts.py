"""Script CRUD, versions, diff, rollback, transfer, search.

Phase (c): every script is private (owner + admins). An admin touching someone else's
script needs sudo, like every other admin action.
"""

import uuid
from typing import Literal

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy import func, select

from app.api.deps import DB, CurrentSession
from app.api.errors import ApiError
from app.api.ratelimits import enforce
from app.models import Script, ScriptVersion, User, UserSession
from app.schemas import (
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
from app.security.sessions import has_sudo
from app.services import audit
from app.services import scripts as svc
from app.services.script_content import EXTENSIONS, ContentError, served_bytes
from app.services.users import InvariantError

router = APIRouter(prefix="/api/scripts", tags=["scripts"])


def _summary(script: Script) -> ScriptSummaryOut:
    return ScriptSummaryOut(
        id=script.id, name=script.name, slug=script.slug, language=script.language,
        tags=script.tags, visibility=script.visibility,
        current_version=script.current_version,
        owner=UserBriefOut.model_validate(script.owner),
        created_at=script.created_at, updated_at=script.updated_at,
    )


def _version_meta(v: ScriptVersion) -> dict:
    return {
        "version": v.version, "sha256": v.sha256, "size_bytes": v.size_bytes,
        "language": v.language, "bom": v.bom, "message": v.message,
        "author": UserBriefOut.model_validate(v.author) if v.author else None,
        "created_at": v.created_at, "secret_findings": v.secret_findings,
    }


def _out(db: DB, user: User, script: Script, saved: ScriptVersion | None = None) -> ScriptOut:
    head = svc.current(db, script)
    return ScriptOut(
        **_summary(script).model_dump(),
        description=script.description, bom=script.bom,
        can_edit=svc.can_edit(user, script),
        head=VersionOut(**_version_meta(head), content=head.content),
        saved_version=saved.version if saved else None,
    )


def _load(db: DB, sess: UserSession, script_id: uuid.UUID, *, edit: bool = False,
          lock: bool = False) -> Script:
    user = sess.user
    script = svc.get_for_update(db, script_id) if lock else db.get(Script, script_id)
    # Same 404 for "missing" and "not yours": no existence oracle.
    if script is None or not svc.can_view(user, script):
        raise ApiError(404, "not_found")
    if edit:
        if not svc.can_edit(user, script):
            raise ApiError(403, "forbidden")
        if svc.acting_on_others(user, script) and not has_sudo(sess):
            raise ApiError(403, "sudo_required")
    return script


def _domain_errors(fn):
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


# --- list / search -----------------------------------------------------------------


@router.get("")
def list_scripts(
    db: DB,
    sess: CurrentSession,
    q: str | None = Query(default=None, max_length=200),
    language: str | None = Query(
        default=None, pattern="^(bash|sh|powershell|python|batch|other)$"),
    tag: str | None = Query(default=None, max_length=32),
    owner: uuid.UUID | None = None,
    visibility: str | None = Query(default=None, pattern="^(private|public)$"),
    sort: Literal["relevance", "updated", "name"] = "relevance",
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> Page[ScriptSummaryOut]:
    stmt, rank = svc.search_query(sess.user, q=q, language=language, tag=tag,
                                  owner_id=owner, visibility=visibility)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    if sort == "name":
        order = [Script.name, Script.id]
    elif sort == "relevance" and rank is not None:
        order = [rank.desc(), Script.updated_at.desc()]
    else:
        order = [Script.updated_at.desc(), Script.id]
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size))
    return Page(items=[_summary(s) for s in rows], total=total, page=page, page_size=page_size)


@router.get("/tags")
def list_tags(db: DB, sess: CurrentSession) -> list[TagCount]:
    tag = func.unnest(Script.tags).label("tag")
    sub = select(tag).where(svc.visible_filter(sess.user)).subquery()
    rows = db.execute(
        select(sub.c.tag, func.count().label("n")).group_by(sub.c.tag)
        .order_by(func.count().desc(), sub.c.tag).limit(200)
    )
    return [TagCount(tag=t, count=n) for t, n in rows]


@router.get("/by-slug/{slug}")
def get_by_slug(slug: str, db: DB, sess: CurrentSession) -> ScriptOut:
    script = svc.resolve_slug(db, slug)
    if script is None or not svc.can_view(sess.user, script):
        raise ApiError(404, "not_found")
    return _out(db, sess.user, script)  # caller redirects if slug != script.slug


# --- CRUD --------------------------------------------------------------------------


@router.post("", status_code=201)
def create_script(
    body: ScriptCreateIn, request: Request, db: DB, sess: CurrentSession
) -> ScriptOut:
    user = sess.user
    enforce(f"script-write:{user.id}", 120, 3600)
    result = _domain_errors(lambda: svc.create(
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
def get_script(script_id: uuid.UUID, db: DB, sess: CurrentSession) -> ScriptOut:
    return _out(db, sess.user, _load(db, sess, script_id))


@router.patch("/{script_id}")
def update_script(
    script_id: uuid.UUID, body: ScriptUpdateIn, request: Request, db: DB, sess: CurrentSession
) -> ScriptOut:
    user = sess.user
    enforce(f"script-write:{user.id}", 120, 3600)
    script = _load(db, sess, script_id, edit=True, lock=True)
    fields = body.model_dump(exclude_none=True,
                             exclude={"content", "message", "base_version"})
    changed = sorted(k for k, v in fields.items() if getattr(script, k) != v)
    old_slug = script.slug
    result = _domain_errors(lambda: svc.update(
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
    db.commit()
    return _out(db, user, script, result.version)


@router.delete("/{script_id}", status_code=204)
def delete_script(script_id: uuid.UUID, request: Request, db: DB, sess: CurrentSession) -> None:
    script = _load(db, sess, script_id, edit=True)
    if not has_sudo(sess):
        raise ApiError(403, "sudo_required")
    svc.soft_delete(script)
    audit.record(db, "script.deleted", actor=sess.user, request=request,
                 target_type="script", target_id=script.id, meta={"slug": script.slug})
    db.commit()


@router.post("/{script_id}/transfer")
def transfer_script(
    script_id: uuid.UUID, body: TransferIn, request: Request, db: DB, sess: CurrentSession
) -> ScriptOut:
    script = _load(db, sess, script_id, edit=True)
    if not has_sudo(sess):
        raise ApiError(403, "sudo_required")
    target = db.get(User, body.new_owner_id)
    if target is None:
        raise ApiError(404, "not_found")
    old_owner = script.owner.email
    _domain_errors(lambda: svc.transfer(db, script, target))
    audit.record(db, "script.transferred", actor=sess.user, request=request,
                 target_type="script", target_id=script.id,
                 meta={"from": old_owner, "to": target.email})
    db.commit()
    return _out(db, sess.user, script)


# --- versions ----------------------------------------------------------------------


@router.get("/{script_id}/versions")
def list_versions(script_id: uuid.UUID, db: DB, sess: CurrentSession) -> list[VersionMetaOut]:
    script = _load(db, sess, script_id)
    rows = db.scalars(select(ScriptVersion).where(ScriptVersion.script_id == script.id)
                      .order_by(ScriptVersion.version.desc()))
    return [VersionMetaOut(**_version_meta(v)) for v in rows]


def _version(db: DB, script: Script, version: int) -> ScriptVersion:
    v = svc.get_version(db, script, version)
    if v is None:
        raise ApiError(404, "not_found")
    return v


@router.get("/{script_id}/versions/{version}")
def get_version(script_id: uuid.UUID, version: int, db: DB, sess: CurrentSession) -> VersionOut:
    v = _version(db, _load(db, sess, script_id), version)
    return VersionOut(**_version_meta(v), content=v.content)


@router.get("/{script_id}/versions/{version}/download")
def download_version(script_id: uuid.UUID, version: int, db: DB, sess: CurrentSession) -> Response:
    script = _load(db, sess, script_id)
    v = _version(db, script, version)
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
    script_id: uuid.UUID, db: DB, sess: CurrentSession,
    from_: int = Query(alias="from", ge=1), to: int = Query(ge=1),
) -> DiffOut:
    script = _load(db, sess, script_id)
    a, b = _version(db, script, from_), _version(db, script, to)
    return DiffOut(from_version=a.version, to_version=b.version, from_sha256=a.sha256,
                   to_sha256=b.sha256, **svc.unified_diff(a, b))


@router.post("/{script_id}/rollback")
def rollback_script(
    script_id: uuid.UUID, body: RollbackIn, request: Request, db: DB, sess: CurrentSession
) -> ScriptOut:
    user = sess.user
    script = _load(db, sess, script_id, edit=True, lock=True)
    result = _domain_errors(lambda: svc.rollback(db, user, script, body.version,
                                                 body.base_version))
    audit.record(db, "script.rolled_back", actor=user, request=request, target_type="script",
                 target_id=script.id,
                 meta={"to": body.version, "version": script.current_version})
    _audit_secrets(db, request, user, script, result.findings)
    db.commit()
    return _out(db, user, script, result.version)
