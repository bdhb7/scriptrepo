from datetime import timedelta

from sqlalchemy import select, update

from app.db import new_session
from app.models import UserSession, WebAuthnCredential
from app.models.base import utcnow
from tests.conftest import create_user
from tests.soft_webauthn import SoftAuthenticator


def _register(api, device: SoftAuthenticator, name: str = "Laptop"):
    options = api.post("/api/account/mfa/webauthn/register/options").json()["publicKey"]
    return api.post("/api/account/mfa/webauthn/register",
                    json={"credential": device.register(options), "name": name})


def _login_with_passkey(api, device: SoftAuthenticator, email: str = "alice@example.com"):
    r = api.login(email)
    assert "webauthn" in r.json()["methods"]
    options = api.post("/api/auth/login/webauthn/options").json()["publicKey"]
    return api.post("/api/auth/login/webauthn/verify",
                    json={"credential": device.assertion(options)})


def test_register_and_login_with_passkey(api):
    create_user()
    api.login("alice@example.com")
    device = SoftAuthenticator()
    r = _register(api, device)
    assert r.status_code == 200, r.text
    assert len(r.json()["recovery_codes"]) == 10
    status = api.get("/api/account/mfa").json()
    assert status["methods"] == ["webauthn"] and status["passkeys"][0]["name"] == "Laptop"
    api.post("/api/auth/logout")

    r = _login_with_passkey(api, device)
    assert r.status_code == 200 and r.json()["status"] == "ok"
    with new_session() as db:
        cred = db.scalar(select(WebAuthnCredential))
        assert cred.sign_count == 1 and cred.last_used_at is not None


def test_registration_options_exclude_existing_credentials(api):
    create_user()
    api.login("alice@example.com")
    _register(api, SoftAuthenticator())
    options = api.post("/api/account/mfa/webauthn/register/options").json()["publicKey"]
    assert len(options["excludeCredentials"]) == 1
    assert options["rp"]["id"] == "testserver"


def test_registration_rejects_wrong_origin(api):
    create_user()
    api.login("alice@example.com")
    device = SoftAuthenticator()
    options = api.post("/api/account/mfa/webauthn/register/options").json()["publicKey"]
    r = api.post("/api/account/mfa/webauthn/register",
                 json={"credential": device.register(options, origin="https://evil.example")})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "webauthn_invalid"


def test_registration_challenge_is_single_use(api):
    create_user()
    api.login("alice@example.com")
    device = SoftAuthenticator()
    options = api.post("/api/account/mfa/webauthn/register/options").json()["publicKey"]
    cred = device.register(options)
    assert api.post("/api/account/mfa/webauthn/register",
                    json={"credential": cred}).status_code == 200
    r = api.post("/api/account/mfa/webauthn/register", json={"credential": cred})
    assert r.status_code == 400


def test_assertion_cannot_be_replayed(api, make_api):
    create_user()
    api.login("alice@example.com")
    device = SoftAuthenticator()
    _register(api, device)
    api.post("/api/auth/logout")

    api.login("alice@example.com")
    options = api.post("/api/auth/login/webauthn/options").json()["publicKey"]
    assertion = device.assertion(options)
    assert api.post("/api/auth/login/webauthn/verify",
                    json={"credential": assertion}).json()["status"] == "ok"

    other = make_api()
    other.login("alice@example.com")
    other.post("/api/auth/login/webauthn/options")  # different challenge
    r = other.post("/api/auth/login/webauthn/verify", json={"credential": assertion})
    assert r.status_code == 401


def test_unknown_authenticator_rejected(api):
    create_user()
    api.login("alice@example.com")
    _register(api, SoftAuthenticator())
    api.post("/api/auth/logout")
    r = _login_with_passkey(api, SoftAuthenticator())  # never registered
    assert r.status_code == 401 and r.json()["detail"]["code"] == "invalid_code"


def test_other_users_passkey_rejected(api, make_api):
    create_user()
    create_user("bob@example.com")
    bob = make_api()
    bob.login("bob@example.com")
    bobs_device = SoftAuthenticator()
    _register(bob, bobs_device)

    api.login("alice@example.com")
    _register(api, SoftAuthenticator())
    api.post("/api/auth/logout")
    r = _login_with_passkey(api, bobs_device)
    assert r.status_code == 401


def test_cloned_authenticator_detected_by_sign_count(api, make_api):
    create_user()
    api.login("alice@example.com")
    device = SoftAuthenticator()
    _register(api, device)
    api.post("/api/auth/logout")
    assert _login_with_passkey(api, device).status_code == 200
    api.post("/api/auth/logout")
    device.sign_count = 0  # a clone that has not seen the latest use
    assert _login_with_passkey(api, device).status_code == 401


def test_reauth_with_passkey(api):
    create_user()
    api.login("alice@example.com")
    device = SoftAuthenticator()
    _register(api, device)
    with new_session() as db:
        db.execute(update(UserSession).values(sudo_until=utcnow() - timedelta(seconds=1)))
        db.commit()
    options = api.post("/api/auth/reauth/webauthn/options").json()["publicKey"]
    r = api.post("/api/auth/reauth/webauthn/verify",
                 json={"credential": device.assertion(options)})
    assert r.status_code == 200 and r.json()["session"]["sudo_until"]


def test_admin_can_enrol_passkey_during_mandatory_setup(api):
    create_user("admin@example.com", role="admin", with_totp=False)
    assert api.login("admin@example.com").json()["status"] == "mfa_setup_required"
    r = _register(api, SoftAuthenticator(), name="YubiKey")
    assert r.status_code == 200 and r.json()["me"]["user"]["role"] == "admin"
    assert api.get("/api/admin/users").status_code == 200


def test_remove_passkey(api):
    create_user()
    api.login("alice@example.com")
    _register(api, SoftAuthenticator(), name="A")
    _register(api, SoftAuthenticator(), name="B")
    passkeys = api.get("/api/account/mfa").json()["passkeys"]
    assert [p["name"] for p in passkeys] == ["A", "B"]
    assert api.delete(f"/api/account/mfa/webauthn/{passkeys[0]['id']}").status_code == 204
    assert [p["name"] for p in api.get("/api/account/mfa").json()["passkeys"]] == ["B"]
