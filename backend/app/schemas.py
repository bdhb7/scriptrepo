import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.security.emails import Email

Role = Literal["admin", "user"]
Locale = Literal["vi", "en"]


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


class AdminUserOut(UserOut):
    locked: bool = False


class SessionInfo(BaseModel):
    sudo_until: datetime | None
    absolute_expires_at: datetime


class MeOut(BaseModel):
    user: UserOut
    session: SessionInfo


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
