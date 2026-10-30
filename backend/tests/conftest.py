"""Integration test fixtures. Runs against a real PostgreSQL (scriptrepo_test) using the
same least-privilege roles as production: migrations as sr_migrator, the app as sr_app."""

import os
import re
from collections.abc import Iterator
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, select, text

from app.config import get_settings
from app.db import new_session
from app.models import Base, EmailOutbox, User
from app.security.passwords import set_password

PASSWORD = "correct horse battery staple"
CLIENT_IP = "203.0.113.10"

if os.environ.get("ENV") != "test":
    raise RuntimeError("Refusing to run tests: ENV must be 'test' (tests wipe the database)")


@pytest.fixture(scope="session")
def migrator_engine() -> Iterator[Engine]:
    engine = create_engine(os.environ["MIGRATOR_DATABASE_URL"])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session", autouse=True)
def _migrated(migrator_engine: Engine) -> None:
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "alembic"))
    cfg.attributes["configure_logger"] = False
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


@pytest.fixture(autouse=True)
def _clean_db(migrator_engine: Engine) -> Iterator[None]:
    yield
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with migrator_engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_truncate"))
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_truncate"))


@pytest.fixture
def settings_override(monkeypatch: pytest.MonkeyPatch):
    """settings_override(admin_allowed_cidrs="10.0.0.0/8", ...)"""

    def apply(**values: Any) -> None:
        for key, value in values.items():
            monkeypatch.setenv(key.upper(), str(value))
        get_settings.cache_clear()

    yield apply
    monkeypatch.undo()
    get_settings.cache_clear()


class Api:
    """Thin wrapper over TestClient that handles the CSRF header like the SPA does."""

    def __init__(self, client: TestClient):
        self.client = client

    def csrf(self) -> str:
        token = self.client.cookies.get(get_settings().csrf_cookie_name)
        if not token:
            token = self.client.get("/api/auth/csrf").json()["csrf"]
        return token

    def get(self, url: str, **kw: Any):
        return self.client.get(url, **kw)

    def _unsafe(self, method: str, url: str, **kw: Any):
        headers = {"X-CSRF-Token": self.csrf(), **kw.pop("headers", {})}
        return self.client.request(method, url, headers=headers, **kw)

    def post(self, url: str, **kw: Any):
        return self._unsafe("POST", url, **kw)

    def patch(self, url: str, **kw: Any):
        return self._unsafe("PATCH", url, **kw)

    def put(self, url: str, **kw: Any):
        return self._unsafe("PUT", url, **kw)

    def delete(self, url: str, **kw: Any):
        return self._unsafe("DELETE", url, **kw)

    def login(self, email: str, password: str = PASSWORD):
        return self.post("/api/auth/login", json={"email": email, "password": password})

    @property
    def session_token(self) -> str | None:
        return self.client.cookies.get(get_settings().session_cookie_name)


def _client() -> TestClient:
    from app.main import create_app

    return TestClient(create_app(), base_url="https://testserver", client=(CLIENT_IP, 50000))


@pytest.fixture
def api() -> Iterator[Api]:
    with _client() as c:
        yield Api(c)


@pytest.fixture
def make_api():
    """Factory for extra independent browser sessions."""
    clients: list[TestClient] = []

    def factory() -> Api:
        c = _client()
        c.__enter__()
        clients.append(c)
        return Api(c)

    yield factory
    for c in clients:
        c.__exit__(None, None, None)


def create_user(
    email: str = "alice@example.com",
    *,
    role: str = "user",
    status: str = "active",
    password: str | None = PASSWORD,
    name: str | None = None,
) -> User:
    with new_session() as db:
        user = User(email=email, display_name=name or email.split("@")[0], role=role,
                    status=status, mfa_required=role == "admin")
        db.add(user)
        db.flush()
        if password:
            set_password(db, user, password)
        db.commit()
        return user


@pytest.fixture
def admin_api(api: Api) -> Api:
    create_user("admin@example.com", role="admin")
    assert api.login("admin@example.com").status_code == 200
    return api


def outbox(to: str | None = None) -> list[EmailOutbox]:
    with new_session() as db:
        stmt = select(EmailOutbox).order_by(EmailOutbox.created_at)
        if to:
            stmt = stmt.where(EmailOutbox.to_addr == to)
        return list(db.scalars(stmt))


def invite_token_for(email: str) -> str:
    body = outbox(email)[-1].body_text
    match = re.search(r"#token=([A-Za-z0-9_-]+)", body)
    assert match, body
    return match.group(1)
