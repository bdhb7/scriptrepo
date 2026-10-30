import json
import logging

from fastapi.testclient import TestClient

from app.logging import REDACTED, JSONFormatter, redact


def test_redacts_sensitive_keys():
    data = redact({"email": "a@b.c", "password": "x", "nested": {"api_token": "y"},
                   "otp_code": "123456", "Authorization": "Bearer abc"})
    assert data == {"email": "a@b.c", "password": REDACTED, "nested": {"api_token": REDACTED},
                    "otp_code": REDACTED, "Authorization": REDACTED}


def test_redacts_credential_looking_values():
    assert "sr_" not in redact("leaked sr_abcdefghijklmnop here")
    assert "abc.def" not in redact("header Bearer abc.def")


def test_formatter_emits_json_and_redacts_extra():
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "hello", (), None)
    record.password = "hunter2hunter2"
    out = json.loads(JSONFormatter().format(record))
    assert out["msg"] == "hello" and out["password"] == REDACTED


def test_access_log_omits_query_string(capsys):
    from app.main import create_app

    with TestClient(create_app(), base_url="https://testserver") as client:
        client.get("/healthz?t=super-secret-share-token")
    output = capsys.readouterr().out
    assert "/healthz" in output
    assert "super-secret-share-token" not in output
