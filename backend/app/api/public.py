"""Anonymous endpoints: public script catalogue, share-link view, client config.

Only approved public versions are exposed here; share links expose the script's current
version (the owner chose to share it). Nothing here reads or requires a session.
"""

from fastapi import APIRouter, Query, Request
from sqlalchemy import any_, func, or_, select

from app.api.deps import DB
from app.api.errors import ApiError
from app.api.ratelimits import enforce
from app.api.scripts import version_meta
from app.config import get_settings
from app.models import Script, ScriptVersion
from app.schemas import AppConfigOut, Page, PublicScriptOut, SharedViewIn, VersionOut
from app.security.client_ip import client_ip
from app.services import registration, sharing
from app.services import scripts as svc
from app.services.script_content import fold

router = APIRouter(prefix="/api", tags=["public"])


@router.get("/config")
def config(db: DB) -> AppConfigOut:
    s = get_settings()
    return AppConfigOut(
        public_base_url=s.public_base_url, raw_base_url=s.raw_base_url,
        public_scripts_enabled=svc.public_enabled(db),
        self_registration_enabled=registration.enabled(db),
        share_link_default_days=s.share_link_default_days,
        share_link_max_days=s.share_link_max_days,
        api_token_max_days=s.api_token_max_days,
    )


def _public_out(script: Script, v: ScriptVersion) -> PublicScriptOut:
    raw = get_settings().raw_base_url
    return PublicScriptOut(
        name=script.name, slug=script.slug, description=script.description,
        language=script.language, tags=script.tags, owner_name=script.owner.display_name,
        version=VersionOut(**{**version_meta(v), "author": None}, content=v.content),
        pinned_url=f"{raw}/r/{script.slug}@{v.version}", latest_url=f"{raw}/r/{script.slug}",
    )


def _require_public(db: DB) -> None:
    if not svc.public_enabled(db):
        raise ApiError(404, "public_disabled")


@router.get("/public/scripts")
def list_public(
    request: Request,
    db: DB,
    q: str | None = Query(default=None, max_length=200),
    language: str | None = Query(
        default=None, pattern="^(bash|sh|powershell|python|batch|other)$"),
    tag: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
) -> Page[dict]:
    enforce(f"public-api:{client_ip(request)}", 300, 300)
    _require_public(db)
    stmt = select(Script).where(Script.deleted_at.is_(None), Script.public_version.is_not(None))
    if language:
        stmt = stmt.where(Script.language == language)
    if tag:
        stmt = stmt.where(fold(tag) == any_(Script.tags))
    rank = None
    if q and q.strip():
        # Searches name/tags/description only: unapproved content must not be searchable.
        folded = fold(q.strip())[:200]
        stmt = stmt.where(or_(
            Script.search_name.op("%>", is_comparison=True)(folded),  # pg_trgm word similarity
            Script.search_name.contains(folded),
            folded == any_(Script.tags),
        ))
        rank = func.word_similarity(folded, Script.search_name)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order = [rank.desc()] if rank is not None else [Script.updated_at.desc()]
    rows = db.scalars(stmt.order_by(*order, Script.id)
                      .offset((page - 1) * page_size).limit(page_size))
    items = [{
        "name": s.name, "slug": s.slug, "language": s.language, "tags": s.tags,
        "version": s.public_version, "owner_name": s.owner.display_name,
        "updated_at": s.updated_at,
    } for s in rows]
    return Page(items=items, total=total, page=page, page_size=page_size)


@router.get("/public/scripts/{slug}")
def get_public(slug: str, request: Request, db: DB) -> PublicScriptOut:
    enforce(f"public-api:{client_ip(request)}", 300, 300)
    _require_public(db)
    script = svc.resolve_slug(db, slug)
    if script is None or script.deleted_at is not None or script.public_version is None:
        raise ApiError(404, "not_found")
    v = svc.get_version(db, script, script.public_version)
    if v is None:
        raise ApiError(404, "not_found")
    return _public_out(script, v)


@router.post("/shared")
def view_shared(body: SharedViewIn, request: Request, db: DB) -> PublicScriptOut:
    """Share-link web view. The token travels in the body (from the URL fragment), never
    in a query string."""
    enforce(f"shared-view:{client_ip(request)}", 60, 600)
    script = svc.resolve_slug(db, body.slug)
    link = sharing.find_link(db, script.id, body.token) \
        if script is not None and script.deleted_at is None else None
    if script is None or link is None:
        raise ApiError(404, "invalid_token")
    sharing.count_access(db, link.id)
    db.commit()
    return _public_out(script, svc.current(db, script))
