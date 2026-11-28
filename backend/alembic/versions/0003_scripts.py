"""scripts, immutable versions, slug registry, full-text search

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, TSVECTOR, UUID

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "scripts",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        # RESTRICT: a user who owns scripts cannot be deleted before a transfer.
        sa.Column(
            "owner_id", UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False,
        ),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("slug", sa.String(100), nullable=False),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("language", sa.String(16), nullable=False),
        sa.Column("tags", ARRAY(sa.String(32)), nullable=False, server_default="{}"),
        sa.Column("visibility", sa.String(16), nullable=False, server_default="private"),
        sa.Column("bom", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("current_version", sa.Integer, nullable=False),
        # Accent-folded, lower-cased copies maintained by the app (no unaccent extension).
        sa.Column("search_name", sa.String(400), nullable=False, server_default=""),
        sa.Column("search_tsv", TSVECTOR, nullable=False),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("deleted_at", TS),
        sa.UniqueConstraint("slug", name="uq_scripts_slug"),
        sa.CheckConstraint(
            "language IN ('bash', 'sh', 'powershell', 'python', 'batch', 'other')",
            name="ck_scripts_language",
        ),
        sa.CheckConstraint("visibility IN ('private', 'public')", name="ck_scripts_visibility"),
        sa.CheckConstraint("bom = false OR language = 'powershell'", name="ck_scripts_bom"),
    )
    op.create_index("ix_scripts_owner_id", "scripts", ["owner_id"])
    op.create_index("ix_scripts_tags", "scripts", ["tags"], postgresql_using="gin")
    op.create_index("ix_scripts_search_tsv", "scripts", ["search_tsv"], postgresql_using="gin")
    op.create_index(
        "ix_scripts_search_name_trgm", "scripts", ["search_name"],
        postgresql_using="gin", postgresql_ops={"search_name": "gin_trgm_ops"},
    )

    # Every slug a script has ever had. Old slugs keep resolving and can never be
    # taken by another script (protects one-liners already pasted into runbooks).
    op.create_table(
        "script_slugs",
        sa.Column("slug", sa.String(100), primary_key=True),
        sa.Column(
            "script_id", UUID(as_uuid=True),
            sa.ForeignKey("scripts.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_script_slugs_script_id", "script_slugs", ["script_id"])

    op.create_table(
        "script_versions",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "script_id", UUID(as_uuid=True),
            sa.ForeignKey("scripts.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("version", sa.Integer, nullable=False),
        # Normalised text (line endings applied, no BOM); served bytes = BOM? + UTF-8.
        sa.Column("content", sa.Text, nullable=False),
        sa.Column("language", sa.String(16), nullable=False),
        sa.Column("bom", sa.Boolean, nullable=False),
        # sha256 of the exact bytes served for this version.
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer, nullable=False),
        sa.Column("message", sa.String(200), nullable=False, server_default=""),
        # Rule names + line numbers only; never the matched value.
        sa.Column("secret_findings", JSONB, nullable=False, server_default="[]"),
        sa.Column(
            "created_by", UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("script_id", "version", name="uq_script_versions_script_id"),
    )

    # --- versions are immutable ---------------------------------------------------
    # Content columns cannot change; only created_by may be nulled (user deletion).
    op.execute(
        """
        CREATE FUNCTION script_versions_immutable() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.script_id, NEW.version, NEW.content, NEW.language, NEW.bom,
                NEW.sha256, NEW.size_bytes, NEW.message, NEW.secret_findings, NEW.created_at)
               IS DISTINCT FROM
               (OLD.script_id, OLD.version, OLD.content, OLD.language, OLD.bom,
                OLD.sha256, OLD.size_bytes, OLD.message, OLD.secret_findings, OLD.created_at)
            THEN
                RAISE EXCEPTION 'script versions are immutable';
            END IF;
            RETURN NEW;
        END $$;
        """
    )
    op.execute(
        "CREATE TRIGGER script_versions_no_modify BEFORE UPDATE ON script_versions "
        "FOR EACH ROW EXECUTE FUNCTION script_versions_immutable()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS script_versions_no_modify ON script_versions")
    op.execute("DROP FUNCTION IF EXISTS script_versions_immutable()")
    op.drop_table("script_versions")
    op.drop_table("script_slugs")
    op.drop_table("scripts")
