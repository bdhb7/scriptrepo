from sqlalchemy import select

from app import cli
from app.db import new_session
from app.models import User
from tests.conftest import PASSWORD, outbox


def test_create_admin_with_password(monkeypatch, api):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    assert cli.main(["create-admin", "--email", "Root@Example.com", "--name", "Root"]) == 0
    with new_session() as db:
        user = db.scalar(select(User).where(User.email == "root@example.com"))
    assert user.role == "admin" and user.status == "active" and user.mfa_required
    assert api.login("root@example.com").status_code == 200


def test_create_admin_by_invite():
    assert cli.main(["create-admin", "--email", "boss@example.com", "--invite"]) == 0
    assert len(outbox("boss@example.com")) == 1


def test_create_admin_duplicate(monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PASSWORD)
    cli.main(["create-admin", "--email", "root@example.com"])
    assert cli.main(["create-admin", "--email", "root@example.com"]) == 1


def test_verify_audit_cli():
    assert cli.main(["verify-audit"]) == 0
