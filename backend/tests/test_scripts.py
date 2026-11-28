import hashlib
from datetime import timedelta

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app.db import new_session
from app.models import AuditLog, Script, ScriptVersion, User, UserSession
from app.models.base import utcnow
from tests.conftest import create_user

BASH = "#!/usr/bin/env bash\r\nset -euo pipefail\r\necho 'xin chào'\r\n"


def _uid(email: str):
    with new_session() as db:
        return db.scalar(select(User.id).where(User.email == email))


def _expire_sudo():
    with new_session() as db:
        db.execute(update(UserSession).values(sudo_until=utcnow() - timedelta(seconds=1)))
        db.commit()


def _create(api, **kw):
    body = {"name": "Dọn dẹp ổ đĩa", "language": "bash", "content": BASH,
            "tags": ["Linux", "disk"], "description": "**Xóa** file tạm"} | kw
    r = api.post("/api/scripts", json=body)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def alice(api):
    create_user()
    api.login("alice@example.com")
    return api


@pytest.fixture
def admin(make_api):
    """Admin in its own browser (admin_api would share the client with alice)."""
    create_user("admin@example.com", role="admin")
    a = make_api()
    assert a.login_full("admin@example.com").json()["status"] == "ok"
    return a


@pytest.fixture
def bob(make_api):
    create_user("bob@example.com")
    b = make_api()
    b.login("bob@example.com")
    return b


# --- create ------------------------------------------------------------------------


def test_create_normalizes_and_hashes(alice):
    s = _create(alice)
    assert s["slug"] == "don-dep-o-dia"
    assert s["visibility"] == "private" and s["current_version"] == 1
    assert s["tags"] == ["linux", "disk"]
    head = s["head"]
    assert head["content"] == BASH.replace("\r\n", "\n")
    expected = BASH.replace("\r\n", "\n").encode()
    assert head["sha256"] == hashlib.sha256(expected).hexdigest()
    assert head["size_bytes"] == len(expected)
    assert head["author"]["email"] == "alice@example.com"
    assert s["can_edit"] is True


def test_powershell_crlf_and_bom(alice):
    s = _create(alice, name="Reset spooler", language="powershell",
                content="Restart-Service Spooler\nWrite-Host ok", bom=True)
    assert s["head"]["content"] == "Restart-Service Spooler\r\nWrite-Host ok"
    data = alice.get(f"/api/scripts/{s['id']}/versions/1/download")
    assert data.content.startswith(b"\xef\xbb\xbf")
    assert hashlib.sha256(data.content).hexdigest() == s["head"]["sha256"]
    assert data.headers["x-script-sha256"] == s["head"]["sha256"]
    assert 'filename="reset-spooler.ps1"' in data.headers["content-disposition"]
    assert data.headers["content-type"].startswith("text/plain")


def test_bom_rejected_for_bash(alice):
    r = alice.post("/api/scripts", json={"name": "x", "language": "bash",
                                         "content": "echo", "bom": True})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "bom_not_allowed"


def test_auto_slug_dedupes_and_custom_slug_validated(alice):
    assert _create(alice)["slug"] == "don-dep-o-dia"
    assert _create(alice)["slug"] == "don-dep-o-dia-2"
    r = alice.post("/api/scripts", json={"name": "x", "slug": "don-dep-o-dia",
                                         "language": "bash", "content": "echo"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "slug_taken"
    for bad in ("Bad Slug", "-x", "a@1", "x" * 101):
        r = alice.post("/api/scripts", json={"name": "x", "slug": bad,
                                             "language": "bash", "content": "echo"})
        assert r.status_code in (409, 422), bad


def test_content_limits(alice):
    r = alice.post("/api/scripts", json={"name": "x", "language": "bash",
                                         "content": "a" * (1024 * 1024 + 1)})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "content_too_large"
    r = alice.post("/api/scripts", json={"name": "x", "language": "bash",
                                         "content": "echo \u0000"})
    assert r.json()["detail"]["code"] == "content_binary"


# --- access ------------------------------------------------------------------------


def test_private_script_hidden_from_other_users(alice, bob):
    s = _create(alice)
    for path in (f"/api/scripts/{s['id']}", f"/api/scripts/{s['id']}/versions",
                 f"/api/scripts/{s['id']}/versions/1/download",
                 f"/api/scripts/by-slug/{s['slug']}"):
        assert bob.get(path).status_code == 404, path
    r = bob.patch(f"/api/scripts/{s['id']}", json={"name": "pwned"})
    assert r.status_code == 404
    assert bob.get("/api/scripts").json()["total"] == 0
    assert bob.get("/api/scripts/tags").json() == []


def test_admin_sees_all_but_needs_sudo_to_edit(alice, admin):
    s = _create(alice)
    assert admin.get(f"/api/scripts/{s['id']}").status_code == 200
    assert admin.get("/api/scripts").json()["total"] == 1
    _expire_sudo()
    r = admin.patch(f"/api/scripts/{s['id']}", json={"name": "renamed"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "sudo_required"
    # The owner does not need sudo for her own script.
    assert alice.patch(f"/api/scripts/{s['id']}", json={"name": "ok"}).status_code == 200


def test_requires_login(api):
    assert api.get("/api/scripts").status_code == 401
    assert api.post("/api/scripts", json={}).status_code in (401, 403)


# --- versions ----------------------------------------------------------------------


def test_edit_creates_new_immutable_version(alice):
    s = _create(alice)
    r = alice.patch(f"/api/scripts/{s['id']}",
                    json={"content": "echo v2\n", "message": "simplify", "base_version": 1})
    assert r.status_code == 200
    body = r.json()
    assert body["current_version"] == 2 and body["saved_version"] == 2
    versions = alice.get(f"/api/scripts/{s['id']}/versions").json()
    assert [v["version"] for v in versions] == [2, 1]
    assert versions[0]["message"] == "simplify"
    old = alice.get(f"/api/scripts/{s['id']}/versions/1").json()
    assert old["content"] == BASH.replace("\r\n", "\n")


def test_metadata_edit_does_not_create_version(alice):
    s = _create(alice)
    r = alice.patch(f"/api/scripts/{s['id']}",
                    json={"name": "New name", "tags": ["x"], "description": "d"})
    assert r.json()["current_version"] == 1 and r.json()["saved_version"] is None
    assert r.json()["slug"] == s["slug"]  # renaming does not silently change the slug


def test_identical_content_does_not_create_version(alice):
    s = _create(alice)
    r = alice.patch(f"/api/scripts/{s['id']}", json={"content": BASH, "base_version": 1})
    assert r.json()["current_version"] == 1


def test_language_change_creates_version_with_new_line_endings(alice):
    s = _create(alice)
    r = alice.patch(f"/api/scripts/{s['id']}",
                    json={"language": "powershell", "base_version": 1})
    head = r.json()["head"]
    assert r.json()["current_version"] == 2 and head["language"] == "powershell"
    assert "\r\n" in head["content"]


def test_content_edit_requires_current_base_version(alice):
    s = _create(alice)
    alice.patch(f"/api/scripts/{s['id']}", json={"content": "echo 2", "base_version": 1})
    r = alice.patch(f"/api/scripts/{s['id']}", json={"content": "echo 3", "base_version": 1})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "version_conflict"
    r = alice.patch(f"/api/scripts/{s['id']}", json={"content": "echo 3"})
    assert r.status_code == 409


def test_versions_are_immutable_in_the_database(alice, migrator_engine):
    s = _create(alice)
    with new_session() as db, pytest.raises(DBAPIError, match="immutable"):
        db.execute(update(ScriptVersion).values(content="rm -rf /"))
        db.commit()
    # Even the schema owner cannot rewrite history.
    with migrator_engine.begin() as conn, pytest.raises(DBAPIError):
        conn.execute(text("UPDATE script_versions SET sha256 = 'x'"))
    assert alice.get(f"/api/scripts/{s['id']}/versions/1").json()["content"].startswith("#!")


def test_diff(alice):
    s = _create(alice, content="a\nb\nc\n")
    alice.patch(f"/api/scripts/{s['id']}", json={"content": "a\nB\nc\nd\n", "base_version": 1})
    d = alice.get(f"/api/scripts/{s['id']}/diff?from=1&to=2").json()
    assert d["added"] == 2 and d["removed"] == 1
    assert "-b" in d["diff"].splitlines() and "+B" in d["diff"].splitlines()
    assert d["diff"].startswith("--- v1\n+++ v2")
    assert alice.get(f"/api/scripts/{s['id']}/diff?from=1&to=9").status_code == 404


def test_rollback_appends_a_version(alice):
    s = _create(alice, content="echo one\n")
    alice.patch(f"/api/scripts/{s['id']}", json={"content": "echo two\n", "base_version": 1})
    r = alice.post(f"/api/scripts/{s['id']}/rollback", json={"version": 1, "base_version": 2})
    assert r.status_code == 200
    body = r.json()
    assert body["current_version"] == 3
    assert body["head"]["content"] == "echo one\n" and body["head"]["message"] == "Rollback to v1"
    assert body["head"]["sha256"] == s["head"]["sha256"]
    r = alice.post(f"/api/scripts/{s['id']}/rollback", json={"version": 3, "base_version": 3})
    assert r.json()["detail"]["code"] == "already_current"
    r = alice.post(f"/api/scripts/{s['id']}/rollback", json={"version": 1, "base_version": 2})
    assert r.json()["detail"]["code"] == "version_conflict"


# --- slugs -------------------------------------------------------------------------


def test_slug_change_keeps_old_slug_reserved_and_resolving(alice, bob):
    s = _create(alice, name="Backup")
    r = alice.patch(f"/api/scripts/{s['id']}", json={"slug": "backup-v2"})
    assert r.json()["slug"] == "backup-v2"
    old = alice.get("/api/scripts/by-slug/backup").json()
    assert old["id"] == s["id"] and old["slug"] == "backup-v2"
    # Nobody else can grab the old slug (supply-chain swap of pasted one-liners).
    r = bob.post("/api/scripts", json={"name": "x", "slug": "backup",
                                       "language": "bash", "content": "echo"})
    assert r.status_code == 409
    assert _create(bob, name="Backup")["slug"] == "backup-2"
    # The owner may switch back.
    assert alice.patch(f"/api/scripts/{s['id']}", json={"slug": "backup"}).status_code == 200


# --- delete & transfer -------------------------------------------------------------


def test_delete_requires_sudo_and_is_soft(alice):
    s = _create(alice)
    _expire_sudo()
    assert alice.delete(f"/api/scripts/{s['id']}").status_code == 403
    alice.post("/api/auth/reauth", json={"password": "correct horse battery staple"})
    assert alice.delete(f"/api/scripts/{s['id']}").status_code == 204
    assert alice.get(f"/api/scripts/{s['id']}").status_code == 404
    assert alice.get("/api/scripts").json()["total"] == 0
    with new_session() as db:
        assert db.get(Script, s["id"]).deleted_at is not None
    # Slug stays reserved after deletion.
    r = alice.post("/api/scripts", json={"name": "x", "slug": s["slug"],
                                         "language": "bash", "content": "echo"})
    assert r.status_code == 409


def test_transfer_ownership(alice, bob):
    s = _create(alice)
    r = alice.post(f"/api/scripts/{s['id']}/transfer",
                   json={"new_owner_id": str(_uid("bob@example.com"))})
    assert r.status_code == 200 and r.json()["owner"]["email"] == "bob@example.com"
    assert alice.get(f"/api/scripts/{s['id']}").status_code == 404
    assert bob.get(f"/api/scripts/{s['id']}").status_code == 200


def test_transfer_to_inactive_user_rejected(alice):
    create_user("gone@example.com", status="disabled")
    s = _create(alice)
    r = alice.post(f"/api/scripts/{s['id']}/transfer",
                   json={"new_owner_id": str(_uid("gone@example.com"))})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "invalid_transfer_target"


def test_deleting_user_requires_script_transfer(admin_api, make_api):
    create_user()
    create_user("bob@example.com")
    alice = make_api()
    alice.login("alice@example.com")
    s = _create(alice)
    uid = _uid("alice@example.com")
    r = admin_api.delete(f"/api/admin/users/{uid}")
    assert r.status_code == 409
    assert r.json()["detail"] == {"code": "scripts_need_transfer", "count": 1}
    bob_id = _uid("bob@example.com")
    assert admin_api.delete(f"/api/admin/users/{uid}?transfer_to={bob_id}").status_code == 204
    with new_session() as db:
        script = db.get(Script, s["id"])
        assert script.owner_id == bob_id
        assert db.scalar(select(ScriptVersion.created_by)) is None  # author removed
        meta = db.scalar(select(AuditLog.meta).where(AuditLog.action == "user.deleted"))
    assert meta["scripts"] == 1


# --- search ------------------------------------------------------------------------


def test_search_full_text_fuzzy_and_filters(alice):
    _create(alice, name="Sao lưu cơ sở dữ liệu", language="bash",
            content="pg_dump mydb > /backup/db.sql\n", tags=["backup"])
    _create(alice, name="Reset Print Spooler", language="powershell",
            content="Restart-Service -Name Spooler\n", tags=["windows"])
    _create(alice, name="Check disk", language="python",
            content="import shutil\nprint(shutil.disk_usage('/'))\n", tags=["linux"])

    def names(**params):
        r = alice.get("/api/scripts", params=params)
        assert r.status_code == 200, r.text
        return [s["name"] for s in r.json()["items"]]

    assert names(q="sao luu") == ["Sao lưu cơ sở dữ liệu"]  # accents folded
    assert names(q="SAO LƯU") == ["Sao lưu cơ sở dữ liệu"]
    assert names(q="pg_dump") == ["Sao lưu cơ sở dữ liệu"]  # content
    assert names(q="Restart-Service") == ["Reset Print Spooler"]
    assert names(q="spoler") == ["Reset Print Spooler"]  # typo -> trigram
    assert names(q="windows") == ["Reset Print Spooler"]  # tag
    assert names(language="python") == ["Check disk"]
    assert names(tag="linux") == ["Check disk"]
    assert sorted(names(sort="name")) == names(sort="name")
    assert len(names()) == 3
    tags = alice.get("/api/scripts/tags").json()
    assert {t["tag"] for t in tags} == {"backup", "windows", "linux"}


def test_search_tolerates_odd_queries(alice):
    _create(alice)
    for q in ["'", "&&", "!!", "a:b", '"unterminated', "-", "()"]:
        assert alice.get("/api/scripts", params={"q": q}).status_code == 200, q


def test_owner_filter_and_directory(alice, admin):
    _create(alice)
    uid = _uid("alice@example.com")
    assert admin.get("/api/scripts", params={"owner": str(uid)}).json()["total"] == 1
    directory = alice.get("/api/users", params={"q": "adm"}).json()
    assert [u["email"] for u in directory] == ["admin@example.com"]
    assert set(directory[0]) == {"id", "email", "display_name"}


# --- secret scanning & audit -------------------------------------------------------


def test_secrets_are_flagged_but_private_save_allowed(alice):
    content = '#!/bin/sh\nDB_PASSWORD="hunter2hunter2"\nexport AWS=AKIA' + 'IOSFODNN7EXAMPLQ\n'
    s = _create(alice, content=content)
    findings = s["head"]["secret_findings"]
    assert {"rule": "hardcoded_password", "line": 2} in findings
    assert {"rule": "aws_access_key_id", "line": 3} in findings
    with new_session() as db:
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "script.secrets_detected"))
        assert entry.meta["count"] == 2 and "hunter2" not in str(entry.meta)


def test_public_script_blocks_secrets():
    """Phase (d) makes scripts public; the guard already lives in the service."""
    from app.services import scripts as svc
    from app.services.script_content import ContentError

    create_user()
    with new_session() as db:
        user = db.scalar(select(User))
        result = svc.create(db, user, name="p", slug=None, description="", language="bash",
                            tags=[], content="echo ok", bom=False, message="")
        result.script.visibility = "public"
        with pytest.raises(ContentError, match="secrets_in_public_script"):
            svc.update(db, user, result.script, base_version=1,
                       content='TOKEN="ghp_' + "a" * 36 + '"', message="")


def test_audit_trail(alice):
    s = _create(alice)
    alice.patch(f"/api/scripts/{s['id']}", json={"content": "echo 2", "base_version": 1,
                                                 "name": "N"})
    with new_session() as db:
        actions = db.scalars(select(AuditLog.action).where(
            AuditLog.target_id == s["id"]).order_by(AuditLog.id)).all()
        meta = db.scalars(select(AuditLog.meta).where(
            AuditLog.action == "script.updated")).one()
    assert actions == ["script.created", "script.updated"]
    assert meta == {"fields": ["name"], "version": 2}
