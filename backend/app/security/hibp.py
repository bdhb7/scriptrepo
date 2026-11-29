"""Optional Have I Been Pwned check using the k-anonymity range API: only the first
5 hex chars of the password's SHA-1 leave the server."""

import hashlib
import logging
import urllib.request

from app.config import get_settings

log = logging.getLogger(__name__)

RANGE_URL = "https://api.pwnedpasswords.com/range/"


def _fetch_range(prefix: str, timeout: float) -> str:
    req = urllib.request.Request(  # noqa: S310 - fixed https URL
        RANGE_URL + prefix,
        headers={"Add-Padding": "true", "User-Agent": "ScriptRepo-password-check"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
        return resp.read().decode("ascii", "replace")


def is_breached(password: str) -> bool:
    s = get_settings()
    if not s.hibp_enabled:
        return False
    # The HIBP range API is keyed by SHA-1 (k-anonymity prefix); not used for security.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        body = _fetch_range(prefix, s.hibp_timeout_seconds)
    except Exception as exc:  # noqa: BLE001 - fail open: availability over this check
        log.warning("hibp check unavailable", extra={"error": type(exc).__name__})
        return False
    for line in body.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix and count.strip() not in ("", "0"):
            return True
    return False
