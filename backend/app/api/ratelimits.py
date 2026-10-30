from app.api.errors import ApiError
from app.security import ratelimit


def enforce(key: str, limit: int, window_seconds: int) -> None:
    """Count a hit and translate RateLimited into HTTP 429."""
    try:
        ratelimit.hit(key, limit, window_seconds)
    except ratelimit.RateLimited as exc:
        raise ApiError(
            429, "rate_limited", headers={"Retry-After": str(exc.retry_after)},
            retry_after=exc.retry_after,
        ) from exc
