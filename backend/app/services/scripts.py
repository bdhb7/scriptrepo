"""Script lifecycle: create, edit (new immutable version), rollback, delete, transfer,
access checks and search."""

import difflib
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import (
    Select,
    and_,
    any_,
    delete,
    exists,
    func,
    literal,
    literal_column,
    or_,
    select,
)
from sqlalchemy import update as sa_update
from sqlalchemy.orm import Session

from app.models import ApprovalRequest, Script, ScriptShare, ScriptSlug, ScriptVersion, User
from app.models.base import utcnow
from app.security import secret_scan
from app.services import settings_store
from app.services.script_content import (
    SLUG_RE,
    ContentError,
    Normalized,
    fold,
    normalize,
    normalize_tags,
    slugify,
)
from app.services.users import InvariantError

SEARCH_CONTENT_CHARS = 200_000  # a tsvector is limited to 1 MB


# --- access ------------------------------------------------------------------------
# Levels, strongest first:
#   manage  owner or admin: edit + sharing, visibility, links, transfer, delete
#   edit    shared with "edit"
#   view    shared with "view": full history
#   public  anyone signed in, approved public version only (no history)


ACCESS_ORDER = ("public", "view", "edit", "manage")


def share_permission(db: Session, user: User, script: Script) -> str | None:
    return db.scalar(select(ScriptShare.permission).where(
        ScriptShare.script_id == script.id, ScriptShare.user_id == user.id
    ))


def public_enabled(db: Session) -> bool:
    return bool(settings_store.get(db, "public_scripts_enabled"))


def access(db: Session, user: User, script: Script) -> str | None:
    if script.deleted_at is not None:
        return None
    if user.is_admin or script.owner_id == user.id:
        return "manage"
    perm = share_permission(db, user, script)
    if perm:
        return perm
    if script.public_version is not None and public_enabled(db):
        return "public"
    return None


def at_least(level: str | None, needed: str) -> bool:
    return level is not None and ACCESS_ORDER.index(level) >= ACCESS_ORDER.index(needed)


def admin_override(db: Session, user: User, script: Script) -> bool:
    """An admin touching a script that is neither theirs nor shared with them for
    editing: treated as an admin action (needs sudo)."""
    return (
        user.is_admin
        and script.owner_id != user.id
        and share_permission(db, user, script) != "edit"
    )


def visible_filter(user: User, *, include_public: bool):
    cond = Script.deleted_at.is_(None)
    if user.is_admin:
        return cond
    shared = exists().where(ScriptShare.script_id == Script.id, ScriptShare.user_id == user.id)
    options = [Script.owner_id == user.id, shared]
    if include_public:
        options.append(Script.public_version.is_not(None))
    return and_(cond, or_(*options))


# --- lookups -----------------------------------------------------------------------


def get_for_update(db: Session, script_id: uuid.UUID) -> Script | None:
    return db.scalar(select(Script).where(Script.id == script_id).with_for_update(of=Script))


def resolve_slug(db: Session, slug: str) -> Script | None:
    """Current or former slug -> script."""
    row = db.get(ScriptSlug, slug.lower()[:100])
    return db.get(Script, row.script_id) if row else None


def get_version(db: Session, script: Script, version: int) -> ScriptVersion | None:
    return db.scalar(select(ScriptVersion).where(
        ScriptVersion.script_id == script.id, ScriptVersion.version == version
    ))


def current(db: Session, script: Script) -> ScriptVersion:
    v = get_version(db, script, script.current_version)
    assert v is not None
    return v


# --- slugs -------------------------------------------------------------------------


def _slug_free(db: Session, slug: str, script_id: uuid.UUID | None) -> bool:
    row = db.get(ScriptSlug, slug)
    return row is None or row.script_id == script_id


def _claim_slug(db: Session, script: Script, wanted: str | None, name: str) -> None:
    if wanted is not None:
        slug = wanted.lower()
        if not SLUG_RE.match(slug):
            raise InvariantError("invalid_slug")
        if not _slug_free(db, slug, script.id):
            raise InvariantError("slug_taken")
    else:
        base = slugify(name)
        slug, n = base, 2
        while not _slug_free(db, slug, script.id):
            suffix = f"-{n}"
            slug = base[: 100 - len(suffix)].rstrip("-") + suffix
            n += 1
    if db.get(ScriptSlug, slug) is None:
        db.add(ScriptSlug(slug=slug, script_id=script.id))
    script.slug = slug


# --- search index ------------------------------------------------------------------


def _reindex(script: Script, content: str) -> None:
    script.search_name = fold(f"{script.name} {script.slug}")[:400]

    def weighted(text: str, weight: str):
        # Untyped literal so Postgres resolves it to "char" (setweight's signature).
        return func.setweight(func.to_tsvector("simple", text), literal_column(f"'{weight}'"))

    script.search_tsv = (
        weighted(fold(script.name + " " + script.slug.replace("-", " ")), "A")
        .op("||")(weighted(fold(" ".join(script.tags)), "A"))
        .op("||")(weighted(fold(script.description), "B"))
        .op("||")(weighted(fold(content[:SEARCH_CONTENT_CHARS]), "C"))
    )


# --- versions ----------------------------------------------------------------------


@dataclass
class SaveResult:
    script: Script
    version: ScriptVersion | None  # None when nothing byte-level changed
    findings: list[dict[str, Any]]


def _add_version(
    db: Session, script: Script, norm: Normalized, actor: User, message: str
) -> ScriptVersion:
    findings = secret_scan.scan(norm.text)
    if findings and script.public_version is not None:
        raise ContentError("secrets_in_public_script")
    number = script.current_version + 1 if script.current_version else 1
    version = ScriptVersion(
        script_id=script.id, version=number, content=norm.text, language=script.language,
        bom=script.bom, sha256=norm.sha256, size_bytes=norm.size, message=message[:200],
        secret_findings=findings, created_by=actor.id,
    )
    db.add(version)
    script.current_version = number
    script.updated_at = utcnow()
    return version


def create(
    db: Session, actor: User, *, name: str, slug: str | None, description: str,
    language: str, tags: list[str], content: str, bom: bool, message: str,
) -> SaveResult:
    norm = normalize(content, language, bom)
    script = Script(
        id=uuid.uuid4(), owner_id=actor.id, name=name, description=description,
        language=language, tags=normalize_tags(tags), bom=bom, current_version=0,
        visibility="private",
    )
    _claim_slug(db, script, slug, name)
    _reindex(script, norm.text)
    db.add(script)
    db.flush()
    version = _add_version(db, script, norm, actor, message or "Initial version")
    db.flush()
    return SaveResult(script, version, version.secret_findings)


def update(
    db: Session, actor: User, script: Script, *, base_version: int | None,
    content: str | None, message: str, **fields: Any,
) -> SaveResult:
    """Metadata changes apply in place; anything that changes the served bytes
    (content, language -> line endings, BOM) creates a new version."""
    if fields.get("language", script.language) != "powershell":
        fields["bom"] = False
    byte_change = content is not None or any(
        k in fields and fields[k] != getattr(script, k) for k in ("language", "bom")
    )
    if byte_change and base_version != script.current_version:
        raise InvariantError("version_conflict")

    head = current(db, script)
    for key in ("name", "description", "language", "bom"):
        if key in fields:
            setattr(script, key, fields[key])
    if script.language != "powershell":
        script.bom = False  # BOM only exists for Windows PowerShell 5.1
    if "tags" in fields:
        script.tags = normalize_tags(fields["tags"])
    if "slug" in fields and fields["slug"] != script.slug:
        _claim_slug(db, script, fields["slug"], script.name)

    version = None
    text = head.content
    if byte_change:
        norm = normalize(content if content is not None else head.content,
                         script.language, script.bom)
        text = norm.text
        if norm.sha256 != head.sha256 or script.language != head.language:
            version = _add_version(db, script, norm, actor, message)
    script.updated_at = utcnow()
    _reindex(script, text)
    db.flush()
    return SaveResult(script, version, version.secret_findings if version else [])


def rollback(
    db: Session, actor: User, script: Script, target: int, base_version: int
) -> SaveResult:
    """History stays immutable: the old content becomes a new version."""
    if base_version != script.current_version:
        raise InvariantError("version_conflict")
    old = get_version(db, script, target)
    if old is None:
        raise InvariantError("version_not_found")
    if target == script.current_version:
        raise InvariantError("already_current")
    script.language, script.bom = old.language, old.bom
    norm = normalize(old.content, old.language, old.bom)
    version = _add_version(db, script, norm, actor, f"Rollback to v{target}")
    _reindex(script, norm.text)
    db.flush()
    return SaveResult(script, version, version.secret_findings)


def soft_delete(script: Script) -> None:
    # The row and its slugs stay: slugs are never reused, raw URLs answer 410 (phase d).
    script.deleted_at = utcnow()


def transfer(db: Session, script: Script, new_owner: User) -> None:
    if new_owner.status != "active":
        raise InvariantError("invalid_transfer_target")
    script.owner_id = new_owner.id
    db.flush()
    db.refresh(script, ["owner"])


def owned_count(db: Session, user_id: uuid.UUID) -> int:
    stmt = select(func.count()).select_from(Script).where(Script.owner_id == user_id)
    return db.scalar(stmt) or 0


def transfer_all(db: Session, from_user: uuid.UUID, to_user: uuid.UUID) -> int:
    """Includes deleted scripts: they still need an owner."""
    return db.execute(
        sa_update(Script).where(Script.owner_id == from_user).values(owner_id=to_user)
    ).rowcount


# --- diff --------------------------------------------------------------------------


def unified_diff(a: ScriptVersion, b: ScriptVersion) -> dict[str, Any]:
    lines = list(difflib.unified_diff(
        a.content.splitlines(), b.content.splitlines(),
        fromfile=f"v{a.version}", tofile=f"v{b.version}", lineterm="", n=3,
    ))
    added = sum(1 for x in lines if x.startswith("+") and not x.startswith("+++"))
    removed = sum(1 for x in lines if x.startswith("-") and not x.startswith("---"))
    return {"diff": "\n".join(lines), "added": added, "removed": removed}


# --- search ------------------------------------------------------------------------


def search_query(
    user: User, *, q: str | None, language: str | None, tag: str | None,
    owner_id: uuid.UUID | None, visibility: str | None, include_public: bool = True,
    shared_with_me: bool = False,
) -> tuple[Select, Any]:
    """Returns (statement, rank expression or None)."""
    stmt = select(Script).where(visible_filter(user, include_public=include_public))
    if shared_with_me:
        stmt = stmt.where(exists().where(
            ScriptShare.script_id == Script.id, ScriptShare.user_id == user.id
        ))
    if language:
        stmt = stmt.where(Script.language == language)
    if tag:
        stmt = stmt.where(fold(tag) == any_(Script.tags))
    if owner_id:
        stmt = stmt.where(Script.owner_id == owner_id)
    if visibility == "public":
        stmt = stmt.where(Script.public_version.is_not(None))
    elif visibility == "private":
        stmt = stmt.where(Script.public_version.is_(None))
    rank = None
    if q and q.strip():
        folded = fold(q.strip())[:200]
        tsq = func.websearch_to_tsquery("simple", folded)
        # pg_trgm word similarity
        fuzzy = literal(folded).op("<%", is_comparison=True)(Script.search_name)
        stmt = stmt.where(or_(Script.search_tsv.op("@@", is_comparison=True)(tsq), fuzzy))
        rank = func.ts_rank(Script.search_tsv, tsq) + func.word_similarity(
            folded, Script.search_name
        )
    return stmt, rank


# --- retention ---------------------------------------------------------------------


def prune_versions(db: Session, keep: int) -> int:
    """Delete old versions beyond the newest `keep` of each script, except versions that
    were ever served publicly (approved), the current one and any awaiting approval.
    The raw endpoint answers 410 Gone for pruned versions."""
    if keep <= 0:
        return 0
    newer = select(func.count()).select_from(ScriptVersion.__table__.alias("n")).where(
        literal_column("n.script_id") == ScriptVersion.script_id,
        literal_column("n.version") > ScriptVersion.version,
    ).scalar_subquery()
    pending = exists().where(
        ApprovalRequest.script_id == ScriptVersion.script_id,
        ApprovalRequest.version == ScriptVersion.version,
        ApprovalRequest.status == "pending",
    )
    current_or_public = exists().where(
        Script.id == ScriptVersion.script_id,
        or_(Script.current_version == ScriptVersion.version,
            Script.public_version == ScriptVersion.version),
    )
    return db.execute(
        delete(ScriptVersion).where(
            ScriptVersion.approved_at.is_(None), newer >= keep, ~pending, ~current_or_public,
        )
    ).rowcount
