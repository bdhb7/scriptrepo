"""Keys derived from SECRET_KEY: AES-GCM for secrets at rest, HMAC for low-entropy codes.

Rotating SECRET_KEY invalidates TOTP secrets and recovery codes (users must re-enrol).
"""

import hashlib
import hmac
import os
from functools import lru_cache

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings

_VERSION = b"\x01"


@lru_cache
def _derive(secret: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(
        secret.encode()
    )


def _key(purpose: str) -> bytes:
    return _derive(get_settings().secret_key.get_secret_value(), f"scriptrepo:{purpose}".encode())


def encrypt(plaintext: bytes, *, aad: bytes, purpose: str = "totp") -> bytes:
    """AES-256-GCM. `aad` binds the ciphertext to its owner (e.g. the user id)."""
    nonce = os.urandom(12)
    return _VERSION + nonce + AESGCM(_key(purpose)).encrypt(nonce, plaintext, aad)


def decrypt(blob: bytes, *, aad: bytes, purpose: str = "totp") -> bytes:
    if blob[:1] != _VERSION:
        raise ValueError("unknown ciphertext version")
    return AESGCM(_key(purpose)).decrypt(blob[1:13], blob[13:], aad)


def keyed_hash(value: str, *, purpose: str) -> str:
    """HMAC-SHA256 for short codes (OTP, recovery codes) so a DB dump alone cannot
    brute-force them offline."""
    return hmac.new(_key(f"hmac:{purpose}"), value.encode(), hashlib.sha256).hexdigest()
