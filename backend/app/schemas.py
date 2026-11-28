import uuid
from datetime import datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.security.emails import Email

Role = Literal["admin", "user"]
Locale = Literal["vi", "en"]
MfaMethod = Literal["totp", "webauthn", "email"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginIn(Strict):
    email: Email
    password: str = Field(min_length=1, max_length=1024)


class PasswordIn(Strict):
    password: str = Field(min_length=1, max_length=1024)


class TokenIn(Strict):
    token: str = Field(min_length=10, max_length=128)


class InviteAcceptIn(TokenIn):
    password: str = Field(min_length=1, max_length=1024)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str
    role: Role
    status: str
    mfa_required: bool
    locale: str
    created_at: datetime
    last_login_at: datetime | None
    mfa_enabled: bool = False
    mfa_methods: list[MfaMethod] = []


class AdminUserOut(UserOut):
    locked: bool = False


class SessionInfo(BaseModel):
    sudo_until: datetime | None
    absolute_expires_at: datetime


class MeOut(BaseModel):
    user: UserOut
    session: SessionInfo


class LoginOut(BaseModel):
    # ok: signed in. mfa_required: send a second factor. mfa_setup_required: enrol one first.
    status: Literal["ok", "mfa_required", "mfa_setup_required"]
    me: MeOut | None = None
    methods: list[str] = []


class CodeIn(Strict):
    code: str = Field(min_length=4, max_length=32)


class MfaVerifyIn(CodeIn):
    method: Literal["totp", "email", "recovery"]


class WebAuthnIn(Strict):
    credential: dict[str, Any]


class PasskeyRegisterIn(WebAuthnIn):
    name: str = Field(default="Passkey", min_length=1, max_length=64)


class ReauthIn(Strict):
    password: str | None = Field(default=None, min_length=1, max_length=1024)
    code: str | None = Field(default=None, min_length=4, max_length=32)

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if (self.password is None) == (self.code is None):
            raise ValueError("provide exactly one of password or code")
        return self


class TotpSetupOut(BaseModel):
    secret: str
    uri: str
    qr_svg: str


class EnrollOut(BaseModel):
    # Shown once, only when the first factor is enrolled.
    recovery_codes: list[str] | None = None
    # Set when enrolment completed a mandatory-setup login.
    me: MeOut | None = None


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


class PasskeyOut(BaseModel):
    id: uuid.UUID
    name: str
    created_at: datetime
    last_used_at: datetime | None
    backed_up: bool


class MfaStatusOut(BaseModel):
    methods: list[MfaMethod]
    usable_methods: list[MfaMethod]
    enforced: bool
    setup_methods: list[MfaMethod]
    passkeys: list[PasskeyOut]
    recovery_codes_remaining: int


class ForgotPasswordIn(Strict):
    email: Email


class ResetPasswordIn(TokenIn):
    password: str = Field(min_length=1, max_length=1024)


class ChangePasswordIn(Strict):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class EmailChangeIn(Strict):
    new_email: Email


class ProfileIn(Strict):
    display_name: str | None = Field(default=None, min_length=1, max_length=100)
    locale: Locale | None = None


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    ip: str
    user_agent: str
    current: bool


class UserCreateIn(Strict):
    email: Email
    display_name: str = Field(min_length=1, max_length=100)
    role: Role = "user"
    locale: Locale = "vi"


class UserUpdateIn(Strict):
    display_name: str | None = Field(default=None, min_length=1, max_length=100)
    role: Role | None = None
    mfa_required: bool | None = None


class SettingsIn(Strict):
    public_scripts_enabled: bool | None = None
    enforce_mfa_all: bool | None = None


class TestEmailIn(Strict):
    to: Email


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    actor_id: uuid.UUID | None
    actor_email: str | None
    action: str
    success: bool
    target_type: str | None
    target_id: str | None
    ip: str | None
    meta: dict


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


# --- scripts -----------------------------------------------------------------------

Language = Literal["bash", "sh", "powershell", "python", "batch", "other"]
# Generous character cap; the real limit (1 MiB of UTF-8) is enforced after normalising.
CONTENT_MAX_CHARS = 1_100_000


class UserBriefOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str


class ScriptIn(BaseModel):
    # No whitespace stripping: leading indentation and the trailing newline are part of
    # the script (and of its SHA-256). Only the name is trimmed.
    model_config = ConfigDict(extra="forbid")

    @field_validator("name", "slug", check_fields=False)
    @classmethod
    def _trim(cls, v: str | None) -> str | None:
        return v.strip() if isinstance(v, str) else v


class ScriptCreateIn(ScriptIn):
    name: str = Field(min_length=1, max_length=200)
    slug: str | None = Field(default=None, min_length=1, max_length=100)
    description: str = Field(default="", max_length=20_000)
    language: Language
    tags: list[str] = Field(default=[], max_length=20)
    content: str = Field(min_length=1, max_length=CONTENT_MAX_CHARS)
    bom: bool = False
    message: str = Field(default="", max_length=200)


class ScriptUpdateIn(ScriptIn):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    slug: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=20_000)
    language: Language | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    bom: bool | None = None
    content: str | None = Field(default=None, min_length=1, max_length=CONTENT_MAX_CHARS)
    message: str = Field(default="", max_length=200)
    # Required whenever the served bytes change (optimistic concurrency).
    base_version: int | None = Field(default=None, ge=1)


class RollbackIn(Strict):
    version: int = Field(ge=1)
    base_version: int = Field(ge=1)


class TransferIn(Strict):
    new_owner_id: uuid.UUID


class SecretFinding(BaseModel):
    rule: str
    line: int


class ScriptSummaryOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    language: Language
    tags: list[str]
    visibility: str
    current_version: int
    owner: UserBriefOut
    created_at: datetime
    updated_at: datetime


class VersionMetaOut(BaseModel):
    version: int
    sha256: str
    size_bytes: int
    language: Language
    bom: bool
    message: str
    author: UserBriefOut | None
    created_at: datetime
    secret_findings: list[SecretFinding]


class VersionOut(VersionMetaOut):
    content: str


class ScriptOut(ScriptSummaryOut):
    description: str
    bom: bool
    can_edit: bool
    head: VersionOut
    # Set by create/update when the saved content triggered the secret scanner.
    saved_version: int | None = None


class DiffOut(BaseModel):
    from_version: int
    to_version: int
    from_sha256: str
    to_sha256: str
    diff: str
    added: int
    removed: int


class TagCount(BaseModel):
    tag: str
    count: int
