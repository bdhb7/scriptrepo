import base64

import pytest
from cryptography.exceptions import InvalidTag

from app.security import totp
from app.security.crypto import decrypt, encrypt

# RFC 6238 appendix B, SHA-1 seed "12345678901234567890".
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize(
    ("unix_time", "expected"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")],
)
def test_rfc6238_vectors(unix_time, expected):
    assert totp.code_at(RFC_SECRET, unix_time // 30) == expected


def test_accepts_one_step_of_drift_only():
    now = 1_700_000_000
    step = totp.current_step(now)
    for delta in (-1, 0, 1):
        code = totp.code_at(RFC_SECRET, step + delta)
        assert totp.match_step(RFC_SECRET, code, last_step=None, now=now) == step + delta
    for delta in (-2, 2):
        code = totp.code_at(RFC_SECRET, step + delta)
        assert totp.match_step(RFC_SECRET, code, last_step=None, now=now) is None


def test_rejects_replayed_and_older_steps():
    now = 1_700_000_000
    step = totp.current_step(now)
    code = totp.code_at(RFC_SECRET, step)
    assert totp.match_step(RFC_SECRET, code, last_step=step, now=now) is None
    assert totp.match_step(RFC_SECRET, code, last_step=step - 1, now=now) == step
    older = totp.code_at(RFC_SECRET, step - 1)
    assert totp.match_step(RFC_SECRET, older, last_step=step, now=now) is None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 34 5x"])
def test_malformed_codes(bad):
    assert totp.match_step(RFC_SECRET, bad, last_step=None) is None


def test_provisioning_uri():
    uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", "a@example.com", "ScriptRepo")
    assert uri.startswith("otpauth://totp/ScriptRepo%3Aa%40example.com?")
    assert "secret=JBSWY3DPEHPK3PXP" in uri and "issuer=ScriptRepo" in uri


def test_secret_encryption_is_bound_to_owner():
    blob = encrypt(b"JBSWY3DPEHPK3PXP", aad=b"user-1")
    assert b"JBSWY3DPEHPK3PXP" not in blob
    assert decrypt(blob, aad=b"user-1") == b"JBSWY3DPEHPK3PXP"
    with pytest.raises(InvalidTag):
        decrypt(blob, aad=b"user-2")
    # Fresh nonce every time.
    assert encrypt(b"x", aad=b"u") != encrypt(b"x", aad=b"u")
