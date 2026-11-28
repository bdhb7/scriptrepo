"""CSRF protection: signed double-submit cookie bound to the session, plus Origin checks.

Token = "<random>.<hmac(secret, random | binding)>" where binding is the sha256 of the
session cookie (or "anon"). The SPA reads the (non-HttpOnly) cookie and echoes it in the
X-CSRF-Token header on every unsafe request.
"""

import hashlib
import hmac
import secrets

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse

from app.config import get_settings
from app.security.sessions import session_token_from
from app.security.tokens import hash_token

HEADER = "x-csrf-token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _binding(session_token: str | None) -> str:
    return hash_token(session_token) if session_token else "anon"


def _sign(rand: str, binding: str) -> str:
    key = get_settings().secret_key.get_secret_value().encode()
    return hmac.new(key, f"csrf|{rand}|{binding}".encode(), hashlib.sha256).hexdigest()


def make_token(session_token: str | None) -> str:
    rand = secrets.token_urlsafe(24)
    return f"{rand}.{_sign(rand, _binding(session_token))}"


def is_valid(token: str, session_token: str | None) -> bool:
    rand, _, sig = token.partition(".")
    if not rand or not sig:
        return False
    return hmac.compare_digest(sig, _sign(rand, _binding(session_token)))


def set_csrf_cookie(response: Response, session_token: str | None) -> str:
    s = get_settings()
    token = make_token(session_token)
    response.set_cookie(
        s.csrf_cookie_name, token, path="/", secure=s.cookie_secure, httponly=False,
        samesite="strict",
    )
    return token


def _forbidden(code: str) -> JSONResponse:
    return JSONResponse({"detail": {"code": code}}, status_code=403)


class CSRFMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint):
        if request.method in SAFE_METHODS or not request.url.path.startswith("/api/"):
            return await call_next(request)

        s = get_settings()
        # API-token clients (CLI, CI) send no cookies, so there is nothing to forge.
        # If a session cookie is present the request is treated as a browser request.
        auth = request.headers.get("authorization", "")
        if auth[:7].lower() == "bearer " and not request.cookies.get(s.session_cookie_name):
            return await call_next(request)
        origin = request.headers.get("origin")
        if origin is not None and origin != s.public_origin:
            return _forbidden("csrf_origin")
        if request.headers.get("sec-fetch-site") == "cross-site":
            return _forbidden("csrf_origin")

        header = request.headers.get(HEADER, "")
        cookie = request.cookies.get(s.csrf_cookie_name, "")
        if (
            not header
            or not hmac.compare_digest(header, cookie)
            or not is_valid(header, session_token_from(request))
        ):
            return _forbidden("csrf_invalid")
        return await call_next(request)
