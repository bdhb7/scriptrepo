"""2FA (TOTP, email OTP, WebAuthn, recovery codes), known devices, mfa_setup sessions

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def _user_fk() -> sa.Column:
    return sa.Column(
        "user_id", UUID(as_uuid=True),
        sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False,
    )


def upgrade() -> None:
    # TOTP secrets are AES-GCM encrypted (app.security.crypto); never stored in clear.
    op.add_column("users", sa.Column("totp_secret_enc", sa.LargeBinary))
    op.add_column("users", sa.Column("totp_pending_enc", sa.LargeBinary))
    op.add_column("users", sa.Column("totp_enabled_at", TS))
    # Highest accepted time step: codes at or below it are replays.
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger))
    op.add_column(
        "users",
        sa.Column("email_otp_enabled", sa.Boolean, nullable=False, server_default=sa.false()),
    )
    op.add_column("users", sa.Column("webauthn_user_handle", sa.LargeBinary(64)))

    op.add_column(
        "sessions", sa.Column("data", JSONB, nullable=False, server_default="{}")
    )
    op.drop_constraint("ck_sessions_state", "sessions", type_="check")
    op.create_check_constraint(
        "ck_sessions_state", "sessions", "state IN ('pending_mfa', 'mfa_setup', 'active')"
    )

    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _user_fk(),
        sa.Column("code_hash", sa.String(64), nullable=False),
        sa.Column("used_at", TS),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_mfa_recovery_codes_user_id", "mfa_recovery_codes", ["user_id"])

    op.create_table(
        "webauthn_credentials",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _user_fk(),
        sa.Column("credential_id", sa.LargeBinary, nullable=False),
        sa.Column("public_key", sa.LargeBinary, nullable=False),
        sa.Column("sign_count", sa.BigInteger, nullable=False, server_default="0"),
        sa.Column("transports", JSONB, nullable=False, server_default="[]"),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("backed_up", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("last_used_at", TS),
        sa.UniqueConstraint("credential_id", name="uq_webauthn_credentials_credential_id"),
    )
    op.create_index("ix_webauthn_credentials_user_id", "webauthn_credentials", ["user_id"])

    op.create_table(
        "known_devices",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        _user_fk(),
        # HMAC of (ip, user agent); used only to decide whether to send a sign-in alert.
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("first_seen_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen_at", TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("user_id", "fingerprint", name="uq_known_devices_user_id"),
    )


def downgrade() -> None:
    op.drop_table("known_devices")
    op.drop_table("webauthn_credentials")
    op.drop_table("mfa_recovery_codes")
    op.execute("DELETE FROM sessions WHERE state = 'mfa_setup'")
    op.drop_constraint("ck_sessions_state", "sessions", type_="check")
    op.create_check_constraint(
        "ck_sessions_state", "sessions", "state IN ('pending_mfa', 'active')"
    )
    op.drop_column("sessions", "data")
    for col in (
        "webauthn_user_handle", "email_otp_enabled", "totp_last_step", "totp_enabled_at",
        "totp_pending_enc", "totp_secret_enc",
    ):
        op.drop_column("users", col)
