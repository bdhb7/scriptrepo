"""Fixed-window rate limiting backed by an UNLOGGED PostgreSQL table.

Counters use their own short transaction so they persist even when the request fails.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from app.db import get_engine

_UPSERT = text(
    """
    INSERT INTO rate_limits (key, window_start, count, expires_at)
    VALUES (:key, :ws, 1, :exp)
    ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1
    RETURNING count
    """
)
_GET = text("SELECT count FROM rate_limits WHERE key = :key AND window_start = :ws")


class RateLimited(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after


def _window(window_seconds: int) -> tuple[datetime, datetime]:
    now = datetime.now(UTC).timestamp()
    start = int(now // window_seconds) * window_seconds
    ws = datetime.fromtimestamp(start, UTC)
    return ws, ws + timedelta(seconds=window_seconds)


def hit(key: str, limit: int, window_seconds: int) -> None:
    """Count one event; raise RateLimited when the limit is exceeded."""
    ws, end = _window(window_seconds)
    with get_engine().begin() as conn:
        count = conn.execute(_UPSERT, {"key": key, "ws": ws, "exp": end}).scalar_one()
    if count > limit:
        raise RateLimited(max(1, int((end - datetime.now(UTC)).total_seconds())))


def count(key: str, window_seconds: int) -> int:
    ws, _ = _window(window_seconds)
    with get_engine().connect() as conn:
        return conn.execute(_GET, {"key": key, "ws": ws}).scalar() or 0


def ensure_below(key: str, limit: int, window_seconds: int) -> None:
    """Raise RateLimited if the counter already reached `limit` (does not increment)."""
    if count(key, window_seconds) >= limit:
        _, end = _window(window_seconds)
        raise RateLimited(max(1, int((end - datetime.now(UTC)).total_seconds())))


def reset(key: str) -> None:
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM rate_limits WHERE key = :key"), {"key": key})


def purge_expired() -> int:
    with get_engine().begin() as conn:
        return conn.execute(text("DELETE FROM rate_limits WHERE expires_at < now()")).rowcount
