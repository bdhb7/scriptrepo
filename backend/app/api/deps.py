from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.config import get_settings
from app.db import get_db
from app.models import User, UserSession
from app.security.client_ip import client_ip, ip_in_networks
from app.security.sessions import has_sudo, load_session

DB = Annotated[Session, Depends(get_db)]


def current_session(request: Request, db: DB) -> UserSession:
    sess = load_session(db, request)
    if sess is None:
        raise ApiError(401, "not_authenticated")
    if sess.state != "active":
        raise ApiError(401, "mfa_pending")
    return sess


CurrentSession = Annotated[UserSession, Depends(current_session)]


def current_user(sess: CurrentSession) -> User:
    return sess.user


CurrentUser = Annotated[User, Depends(current_user)]


def require_sudo(sess: CurrentSession) -> UserSession:
    if not has_sudo(sess):
        raise ApiError(403, "sudo_required")
    return sess


SudoSession = Annotated[UserSession, Depends(require_sudo)]


def require_admin(request: Request, user: CurrentUser) -> User:
    if not user.is_admin:
        raise ApiError(403, "forbidden")
    networks = get_settings().admin_networks
    if networks and not ip_in_networks(client_ip(request), networks):
        raise ApiError(403, "admin_ip_not_allowed")
    return user


AdminUser = Annotated[User, Depends(require_admin)]
