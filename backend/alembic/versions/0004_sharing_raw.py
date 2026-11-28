"""sharing, share links, public approval, API tokens, raw counters, webhooks, sr_raw grants

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, UUID

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def _fk(table: str, ondelete: str, nullable: bool = False, name: str | None = None):
    col = name or f"{table.rstrip('s')}_id"
    return sa.Column(
        col, UUID(as_uuid=True), sa.ForeignKey(f"{table}.id", ondelete=ondelete),
        nullable=nullable,
    )


def upgrade() -> None:
    # Version actually served publicly (latest approved); NULL = not public.
    op.add_column("scripts", sa.Column("public_version", sa.Integer))
    # Approval marks are not content: the immutability trigger does not cover them.
    op.add_column("script_versions", sa.Column("approved_at", TS))
    op.add_column(
        "script_versions",
        sa.Column("approved_by", UUID(as_uuid=True),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
    )

    op.create_table(
        "script_shares",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _fk("scripts", "CASCADE"),
        _fk("users", "CASCADE"),
        sa.Column("permission", sa.String(8), nullable=False),
        _fk("users", "SET NULL", nullable=True, name="created_by"),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("script_id", "user_id", name="uq_script_shares_script_id"),
        sa.CheckConstraint("permission IN ('view', 'edit')", name="ck_script_shares_permission"),
    )
    op.create_index("ix_script_shares_user_id", "script_shares", ["user_id"])

    op.create_table(
        "share_links",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _fk("scripts", "CASCADE"),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("label", sa.String(100), nullable=False, server_default=""),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("revoked_at", TS),
        sa.Column("access_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("last_access_at", TS),
        _fk("users", "SET NULL", nullable=True, name="created_by"),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("token_hash", name="uq_share_links_token_hash"),
    )
    op.create_index("ix_share_links_script_id", "share_links", ["script_id"])

    op.create_table(
        "approval_requests",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _fk("scripts", "CASCADE"),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        _fk("users", "SET NULL", nullable=True, name="requested_by"),
        sa.Column("requested_at", TS, nullable=False, server_default=sa.func.now()),
        _fk("users", "SET NULL", nullable=True, name="decided_by"),
        sa.Column("decided_at", TS),
        sa.Column("note", sa.String(500), nullable=False, server_default=""),
        sa.CheckConstraint("kind IN ('publish', 'update')", name="ck_approval_requests_kind"),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled', 'superseded')",
            name="ck_approval_requests_status",
        ),
    )
    op.create_index("ix_approval_requests_script_id", "approval_requests", ["script_id"])
    # At most one pending request per script.
    op.create_index(
        "uq_approval_requests_pending", "approval_requests", ["script_id"], unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )

    op.create_table(
        "api_tokens",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _fk("users", "CASCADE"),
        sa.Column("name", sa.String(100), nullable=False),
        # First characters of the token, shown in the UI to recognise it.
        sa.Column("prefix", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("scopes", ARRAY(sa.String(32)), nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("revoked_at", TS),
        sa.Column("last_used_at", TS),
        sa.Column("last_used_ip", sa.String(45)),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("token_hash", name="uq_api_tokens_token_hash"),
    )
    op.create_index("ix_api_tokens_user_id", "api_tokens", ["user_id"])

    op.create_table(
        "raw_counters",
        sa.Column("script_id", UUID(as_uuid=True),
                  sa.ForeignKey("scripts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("day", sa.Date, nullable=False),
        sa.Column("hits", sa.BigInteger, nullable=False, server_default="0"),
        sa.PrimaryKeyConstraint("script_id", "version", "day", name="pk_raw_counters"),
    )

    op.create_table(
        "webhook_outbox",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("channel", sa.String(16), nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
        sa.Column("next_attempt_at", TS, nullable=False),
        sa.Column("last_error", sa.String(500)),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("sent_at", TS),
        sa.CheckConstraint(
            "channel IN ('slack', 'teams', 'telegram')", name="ck_webhook_outbox_channel"
        ),
    )
    op.create_index("ix_webhook_outbox_status", "webhook_outbox", ["status"])

    # --- sr_raw: read-only + counters, never secrets ---------------------------------
    for table in ("scripts", "script_versions", "script_slugs", "script_shares",
                  "share_links", "api_tokens", "system_settings"):
        op.execute(f"GRANT SELECT ON {table} TO sr_raw")
    # Column-level: no password hashes, TOTP secrets or WebAuthn handles.
    op.execute(
        "GRANT SELECT (id, email, display_name, role, status, locale) ON users TO sr_raw"
    )
    op.execute("GRANT UPDATE (access_count, last_access_at) ON share_links TO sr_raw")
    op.execute("GRANT UPDATE (last_used_at, last_used_ip) ON api_tokens TO sr_raw")
    op.execute("GRANT SELECT, INSERT, UPDATE ON raw_counters TO sr_raw")
    op.execute("GRANT SELECT, INSERT, UPDATE ON rate_limits TO sr_raw")
    op.execute("GRANT INSERT ON email_outbox, webhook_outbox TO sr_raw")


def downgrade() -> None:
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sr_raw")
    op.execute("REVOKE ALL (id, email, display_name, role, status, locale) ON users FROM sr_raw")
    for table in ("webhook_outbox", "raw_counters", "api_tokens", "approval_requests",
                  "share_links", "script_shares"):
        op.drop_table(table)
    op.drop_column("script_versions", "approved_by")
    op.drop_column("script_versions", "approved_at")
    op.drop_column("scripts", "public_version")
