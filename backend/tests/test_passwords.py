from app.db import new_session
from app.models import User
from app.security.passwords import (
    hash_password,
    policy_errors,
    reused_recent_password,
    set_password,
    verify_password,
)
from tests.conftest import create_user


def test_hash_is_argon2id_and_verifies():
    h = hash_password("a long enough password")
    assert h.startswith("$argon2id$")
    assert verify_password(h, "a long enough password")
    assert not verify_password(h, "wrong password!!")


def test_verify_without_hash_is_false():
    assert verify_password(None, "anything at all") is False


def test_policy_min_length_12():
    assert "password_too_short" in policy_errors("short-pw-11")
    assert policy_errors("twelve chars") == []


def test_policy_rejects_email_and_common():
    assert "password_matches_email" in policy_errors("bob.smith.it", "bob.smith.it@example.com")
    assert "password_too_common" in policy_errors("password1234")
    assert "password_too_common" in policy_errors("aaaaaaaaaaaaaaa")


def test_policy_max_length():
    assert "password_too_long" in policy_errors("x" * 129 + "abcd")


def test_password_history_blocks_reuse():
    user = create_user("hist@example.com", password="first password value")
    with new_session() as db:
        u = db.get(User, user.id)
        assert reused_recent_password(db, u, "first password value")
        set_password(db, u, "second password value")
        db.commit()
        assert reused_recent_password(db, u, "first password value")
        assert reused_recent_password(db, u, "second password value")
        assert not reused_recent_password(db, u, "brand new password value")
