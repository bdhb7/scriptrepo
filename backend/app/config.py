"""Application settings. Secrets are read from environment / .env only."""

from functools import cached_property, lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Network = IPv4Network | IPv6Network


def _parse_cidrs(value: str) -> list[Network]:
    return [ip_network(part.strip(), strict=False) for part in value.split(",") if part.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    env: Literal["dev", "test", "prod"] = "prod"
    log_level: str = "INFO"

    secret_key: SecretStr = Field(min_length=32)
    database_url: SecretStr
    migrator_database_url: SecretStr | None = None

    public_base_url: str
    raw_base_url: str

    cookie_secure: bool = True
    session_idle_minutes: int = Field(default=30, ge=1)
    session_absolute_hours: int = Field(default=12, ge=1)
    sudo_minutes: int = Field(default=10, ge=1)

    invite_ttl_hours: int = 48
    reset_ttl_minutes: int = 30
    email_change_ttl_hours: int = 24
    emergency_lock_ttl_days: int = 7

    # Time allowed between the password step and the second factor.
    mfa_pending_minutes: int = Field(default=5, ge=1)
    # Time allowed to enrol a second factor when it is mandatory.
    mfa_setup_minutes: int = Field(default=15, ge=1)
    mfa_max_attempts: int = 5
    email_otp_ttl_minutes: int = 5
    email_otp_max_attempts: int = 5
    registration_ttl_minutes: int = 15
    recovery_code_count: int = 10
    # WebAuthn relying party ID; defaults to the PUBLIC_BASE_URL host.
    webauthn_rp_id: str = ""

    # Check new passwords against Have I Been Pwned (k-anonymity range API).
    # Needs outbound HTTPS to api.pwnedpasswords.com; fails open if unreachable.
    hibp_enabled: bool = False
    hibp_timeout_seconds: float = 3.0

    password_min_length: int = Field(default=12, ge=12)
    password_max_length: int = 128
    password_history: int = Field(default=5, ge=1)

    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    login_ip_limit: int = 30
    login_ip_window_minutes: int = 15

    # Comma-separated CIDRs. Empty = no restriction.
    admin_allowed_cidrs: str = ""
    # Comma-separated CIDRs of reverse proxies whose X-Forwarded-For is trusted.
    trusted_proxies: str = ""

    # Public approval: may an admin approve a version they authored/requested themselves?
    allow_self_approval: bool = False
    share_link_default_days: int = Field(default=7, ge=1)
    share_link_max_days: int = Field(default=90, ge=1)
    api_token_max_days: int = Field(default=365, ge=1, le=365)
    # Raw endpoint limits (per client IP).
    raw_rate_limit_per_minute: int = 120
    # Failed raw lookups (401/404/410) per IP in 10 minutes before an admin alert + block.
    raw_fail_alert_threshold: int = 30

    # Optional admin alert webhooks. Secrets: set via .env only.
    webhook_slack_url: SecretStr = SecretStr("")
    webhook_teams_url: SecretStr = SecretStr("")
    webhook_telegram_bot_token: SecretStr = SecretStr("")
    webhook_telegram_chat_id: str = ""
    webhook_timeout_seconds: float = 10.0

    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_security: Literal["starttls", "ssl", "none"] = "starttls"
    smtp_user: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = "ScriptRepo <no-reply@localhost>"
    smtp_timeout: int = 15

    @field_validator("public_base_url", "raw_base_url")
    @classmethod
    def _strip_slash(cls, v: str) -> str:
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("must be an absolute http(s) URL")
        return v.rstrip("/")

    @cached_property
    def public_origin(self) -> str:
        parts = urlsplit(self.public_base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @cached_property
    def raw_origin(self) -> str:
        parts = urlsplit(self.raw_base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @cached_property
    def rp_id(self) -> str:
        return self.webauthn_rp_id or (urlsplit(self.public_base_url).hostname or "")

    @cached_property
    def admin_networks(self) -> list[Network]:
        return _parse_cidrs(self.admin_allowed_cidrs)

    @cached_property
    def trusted_proxy_networks(self) -> list[Network]:
        return _parse_cidrs(self.trusted_proxies)

    @property
    def session_cookie_name(self) -> str:
        # __Host- prefix: Secure, Path=/, no Domain -> never sent to the raw domain.
        return "__Host-sr_session" if self.cookie_secure else "sr_session"

    @property
    def csrf_cookie_name(self) -> str:
        return "__Host-sr_csrf" if self.cookie_secure else "sr_csrf"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
