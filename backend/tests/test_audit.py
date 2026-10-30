import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db import get_engine, new_session
from app.services import audit
from tests.conftest import create_user


def _some_entries(n: int = 3) -> None:
    with new_session() as db:
        for i in range(n):
            audit.record(db, "test.event", actor_email="t@example.com", meta={"i": i})
        db.commit()


def test_chain_verifies():
    _some_entries()
    with new_session() as db:
        assert audit.verify_chain(db) == (True, None)


def test_tampering_is_detected(migrator_engine):
    _some_entries()
    with migrator_engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_modify"))
        conn.execute(text("UPDATE audit_log SET action = 'forged' WHERE id = 2"))
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_modify"))
    with new_session() as db:
        assert audit.verify_chain(db) == (False, 2)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_log SET action = 'x'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ],
)
def test_app_role_cannot_modify_audit_log(sql):
    _some_entries(1)
    with pytest.raises(DBAPIError, match="permission denied"), get_engine().begin() as conn:
        conn.execute(text(sql))


def test_owner_blocked_by_trigger(migrator_engine):
    _some_entries(1)
    with pytest.raises(DBAPIError, match="append-only"), migrator_engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_log"))


def test_app_role_has_no_ddl():
    with pytest.raises(DBAPIError, match="permission denied"), get_engine().begin() as conn:
        conn.execute(text("CREATE TABLE evil (id int)"))


def test_app_role_is_not_superuser():
    with get_engine().connect() as conn:
        assert conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
                            ).scalar() is False


def test_login_events_are_chained(api):
    create_user()
    api.login("alice@example.com", "wrong password here")
    api.login("alice@example.com")
    with new_session() as db:
        assert audit.verify_chain(db)[0]
