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


def any_session(request: Request, db: DB) -> UserSession:
    sess = load_session(db, request)
    if sess is None:
        raise ApiError(401, "not_authenticated")
    return sess


AnySession = Annotated[UserSession, Depends(any_session)]


def current_session(sess: AnySession) -> UserSession:
    if sess.state == "pending_mfa":
        raise ApiError(401, "mfa_pending")
    if sess.state == "mfa_setup":
        raise ApiError(403, "mfa_setup_required")
    return sess


CurrentSession = Annotated[UserSession, Depends(current_session)]


def pending_session(sess: AnySession) -> UserSession:
    """Password verified, second factor outstanding."""
    if sess.state != "pending_mfa":
        raise ApiError(401, "not_authenticated")
    return sess


PendingSession = Annotated[UserSession, Depends(pending_session)]


def enrolling_session(sess: AnySession) -> UserSession:
    """May add a second factor: a full session in sudo mode, or a session that is
    required to enrol before it can do anything else."""
    if sess.state == "mfa_setup":
        return sess
    sess = current_session(sess)
    if not has_sudo(sess):
        raise ApiError(403, "sudo_required")
    return sess


EnrollingSession = Annotated[UserSession, Depends(enrolling_session)]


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
