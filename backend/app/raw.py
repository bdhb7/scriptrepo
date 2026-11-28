"""Raw script endpoint, served from RAW_BASE_URL by its own process:

    uvicorn app.raw:create_app --factory   (DATABASE_URL = the sr_raw role)

    GET /r/{slug}            latest version visible to the caller
    GET /r/{slug}@{version}  pinned version
    ?t=<share token>         share link (any version of that script)
    Authorization: Bearer sr_...   personal API token with scripts:read

Isolation (spec 10.3): no session code, never reads or sets cookies, plain text only,
`CSP: default-src 'none'; sandbox`. The DB role can only read the columns used below,
bump counters and queue alert emails; it cannot read password hashes or TOTP secrets,
so every query lists its columns explicitly (no ORM entity loads of users).
"""

import contextlib
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import get_settings
from app.db import get_engine, new_session
from app.logging import AccessLogMiddleware, configure_logging
from app.models import (
    ApiToken,
    RawCounter,
    Script,
    ScriptShare,
    ScriptSlug,
    ScriptVersion,
    ShareLink,
    SystemSetting,
    User,
)
from app.security import ratelimit
from app.security.client_ip import client_ip
from app.security.tokens import hash_token
from app.services import alerts
from app.services.script_content import EXTENSIONS, served_bytes

log = logging.getLogger("app.raw")

REF_RE = re.compile(
    r"^(?P<slug>[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?)(?:@(?P<version>[1-9]\d{0,8}))?$"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Frame-Options": "DENY",
}
FAIL_WINDOW = 600


class RawError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None):
        self.status, self.message, self.headers = status, message, headers or {}


@dataclass
class Target:
    id: uuid.UUID
    slug: str
    owner_id: uuid.UUID
    current_version: int
    public_version: int | None
    deleted: bool


# --- lookups (explicit columns only) ------------------------------------------------


def _script(db: Session, slug: str) -> Target | None:
    row = db.execute(
        select(Script.id, Script.slug, Script.owner_id, Script.current_version,
               Script.public_version, Script.deleted_at)
        .join(ScriptSlug, ScriptSlug.script_id == Script.id)
        .where(ScriptSlug.slug == slug)
    ).first()
    if row is None:
        return None
    return Target(row.id, row.slug, row.owner_id, row.current_version, row.public_version,
                  row.deleted_at is not None)


def _public_enabled(db: Session) -> bool:
    value = db.scalar(select(SystemSetting.value).where(
        SystemSetting.key == "public_scripts_enabled"))
    return True if value is None else bool(value)


def _token_user(db: Session, token: str, ip: str) -> tuple[uuid.UUID, str, list[str]] | None:
    """(user_id, role, scopes) for a live token of an active user."""
    if not token.startswith("sr_") or len(token) > 128:
        return None
    row = db.execute(
        select(ApiToken.id, ApiToken.user_id, ApiToken.scopes, ApiToken.expires_at,
               ApiToken.revoked_at, User.role, User.status)
        .join(User, User.id == ApiToken.user_id)
        .where(ApiToken.token_hash == hash_token(token))
    ).first()
    if row is None or row.revoked_at is not None or row.expires_at <= datetime.now(UTC) \
            or row.status != "active":
        return None
    db.execute(update(ApiToken).where(ApiToken.id == row.id)
               .values(last_used_at=datetime.now(UTC), last_used_ip=ip))
    return row.user_id, row.role, list(row.scopes)


def _is_shared(db: Session, script_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    return db.scalar(select(ScriptShare.id).where(
        ScriptShare.script_id == script_id, ScriptShare.user_id == user_id)) is not None


def _share_link(db: Session, script_id: uuid.UUID, token: str) -> uuid.UUID | None:
    if not token or len(token) > 128:
        return None
    row = db.execute(
        select(ShareLink.id, ShareLink.script_id, ShareLink.expires_at, ShareLink.revoked_at)
        .where(ShareLink.token_hash == hash_token(token))
    ).first()
    if row is None or row.script_id != script_id or row.revoked_at is not None \
            or row.expires_at <= datetime.now(UTC):
        return None
    return row.id


# --- request handling ---------------------------------------------------------------


def _resolve(db: Session, request: Request, slug: str, pinned: int | None):
    target = _script(db, slug)
    if target is None:
        raise RawError(404, "Not found")
    if target.deleted:
        raise RawError(410, "This script has been deleted")

    ip = client_ip(request)
    auth = request.headers.get("authorization", "")
    scheme, _, bearer = auth.partition(" ")
    share_token = request.query_params.get("t")
    link_id = None

    if scheme.lower() == "bearer" and bearer.strip():
        found = _token_user(db, bearer.strip(), ip)
        if found is None:
            raise RawError(401, "Invalid or expired token", {"WWW-Authenticate": "Bearer"})
        user_id, role, scopes = found
        if "scripts:read" not in scopes:
            raise RawError(403, "Token lacks the scripts:read scope")
        if role == "admin" or user_id == target.owner_id or _is_shared(db, target.id, user_id):
            full = True
        elif target.public_version is not None and _public_enabled(db):
            full = False
        else:
            raise RawError(404, "Not found")
    elif share_token:
        link_id = _share_link(db, target.id, share_token)
        if link_id is None:
            raise RawError(404, "Not found")
        full = True
    elif target.public_version is not None and _public_enabled(db):
        full = False
    else:
        raise RawError(404, "Not found")

    if full:
        number = pinned or target.current_version
        approved_only = False
    else:
        number = pinned or target.public_version
        approved_only = True

    v = db.execute(
        select(ScriptVersion.version, ScriptVersion.content, ScriptVersion.language,
               ScriptVersion.bom, ScriptVersion.sha256, ScriptVersion.approved_at)
        .where(ScriptVersion.script_id == target.id, ScriptVersion.version == number)
    ).first()
    if v is None:
        if number < target.current_version:
            raise RawError(410, f"Version {number} is no longer available")
        raise RawError(404, "Not found")
    if approved_only and v.approved_at is None:
        # Unapproved versions are never served publicly (spec 10.1).
        raise RawError(404, "Not found")
    return target, v, link_id


def _count(db: Session, script_id: uuid.UUID, version: int, link_id: uuid.UUID | None) -> None:
    db.execute(
        insert(RawCounter)
        .values(script_id=script_id, version=version, day=datetime.now(UTC).date(), hits=1)
        .on_conflict_do_update(
            index_elements=["script_id", "version", "day"],
            set_={"hits": RawCounter.hits + 1},
        )
    )
    if link_id is not None:
        db.execute(update(ShareLink).where(ShareLink.id == link_id).values(
            access_count=ShareLink.access_count + 1, last_access_at=datetime.now(UTC)))


def _record_failure(request: Request) -> None:
    """Count failed lookups per IP. Reaching the threshold alerts admins once; the
    ensure_below() check at the top of the handler then blocks the IP for the window."""
    s = get_settings()
    ip = client_ip(request)
    key = f"raw-fail:{ip}"
    with contextlib.suppress(ratelimit.RateLimited):
        ratelimit.hit(key, s.raw_fail_alert_threshold, FAIL_WINDOW)
    if ratelimit.count(key, FAIL_WINDOW) == s.raw_fail_alert_threshold:
        with new_session() as db:
            alerts.notify_admins(
                db, "raw_anomaly",
                f"IP: {ip}\n{s.raw_fail_alert_threshold} failed raw requests (401/404/410) "
                f"in {FAIL_WINDOW // 60} minutes; blocked for the rest of the window.",
            )
            db.commit()


def _text(status: int, message: str, headers: dict[str, str] | None = None) -> Response:
    return PlainTextResponse(message + "\n", status_code=status,
                             headers={**SECURITY_HEADERS, **(headers or {})})


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(title="ScriptRepo raw", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(AccessLogMiddleware)  # path only, never the query (share tokens)

    @app.get("/r/{ref}")
    def raw(ref: str, request: Request) -> Response:
        s = get_settings()
        ip = client_ip(request)
        try:
            ratelimit.ensure_below(f"raw-fail:{ip}", s.raw_fail_alert_threshold, FAIL_WINDOW)
            ratelimit.hit(f"raw-ip:{ip}", s.raw_rate_limit_per_minute, 60)
        except ratelimit.RateLimited as exc:
            return _text(429, "Too many requests", {"Retry-After": str(exc.retry_after)})

        match = REF_RE.match(ref.lower())
        try:
            if match is None:
                raise RawError(404, "Not found")
            pinned = int(match["version"]) if match["version"] else None
            with new_session() as db:
                target, v, link_id = _resolve(db, request, match["slug"], pinned)
                _count(db, target.id, v.version, link_id)
                db.commit()
        except RawError as err:
            if err.status in (401, 404, 410):
                _record_failure(request)
            return _text(err.status, err.message, err.headers)

        filename = f"{target.slug}{EXTENSIONS[v.language]}"
        return Response(
            content=served_bytes(v.content, v.bom),
            media_type="text/plain; charset=utf-8",
            headers={
                **SECURITY_HEADERS,
                "X-Script-SHA256": v.sha256,
                "X-Script-Version": str(v.version),
                "Content-Disposition": f'inline; filename="{filename}"',
            },
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> JSONResponse:
        try:
            with get_engine().connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "unavailable"}, 503, headers=SECURITY_HEADERS)
        return JSONResponse({"status": "ok"}, headers=SECURITY_HEADERS)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
        # Unknown paths, wrong methods: plain text too, never HTML or JSON echoes.
        return _text(exc.status_code, "Not found" if exc.status_code == 404 else "Error")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> Response:
        log.exception("unhandled raw error", extra={"path": request.url.path})
        return _text(500, "Internal error")

    return app
