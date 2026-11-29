from ipaddress import ip_address

from fastapi import Request

from app.config import get_settings


def _is_trusted(addr: str) -> bool:
    try:
        ip = ip_address(addr)
    except ValueError:
        return False
    return any(ip in net for net in get_settings().trusted_proxy_networks)


def client_ip(request: Request) -> str:
    """Real client IP. X-Forwarded-For is honoured only when the peer is a trusted proxy;
    we walk the chain right-to-left and return the first untrusted hop."""
    peer = request.client.host if request.client else "0.0.0.0"  # noqa: S104  # nosec B104
    if not _is_trusted(peer):
        return peer
    xff = request.headers.get("x-forwarded-for")
    if not xff:
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ip_address(hop)
        except ValueError:
            return peer
        if not _is_trusted(hop):
            return hop
    return hops[0] if hops else peer


def ip_in_networks(addr: str, networks: list) -> bool:
    try:
        ip = ip_address(addr)
    except ValueError:
        return False
    return any(ip in net for net in networks)
