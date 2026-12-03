import hmac
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from redis.asyncio import Redis

from app.core.config import get_settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class Role(StrEnum):
    """RBAC roles for Spectra API access."""

    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


@dataclass(frozen=True)
class APIKeyIdentity:
    """Decoded identity and role for an API key."""

    user_id: str
    role: Role


def decode_api_key(api_key: str) -> APIKeyIdentity:
    """Decode API key into (user_id, Role). Supports role-prefixed keys and master key."""
    settings = get_settings()
    if hmac.compare_digest(api_key, settings.api_key):
        return APIKeyIdentity(user_id="api-admin", role=Role.ADMIN)

    parts = api_key.split(":", 2)
    if len(parts) == 3:
        role_str, user_id, secret = parts
        if hmac.compare_digest(secret, settings.api_key) or hmac.compare_digest(
            secret, settings.secret_key
        ):
            try:
                return APIKeyIdentity(user_id=user_id or role_str, role=Role(role_str))
            except ValueError:
                pass

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing API key",
    )


async def get_api_key(api_key: str | None = Security(api_key_header)) -> str:
    """Validate incoming X-API-Key header against configured API keys."""
    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    decode_api_key(api_key)
    return api_key


def require_role(*roles: Role) -> Callable[[str], str]:
    """FastAPI dependency enforcing that the caller holds one of the allowed RBAC roles."""

    def checker(api_key: str = Depends(get_api_key)) -> str:
        identity = decode_api_key(api_key)
        if identity.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return identity.user_id

    return checker


class RateLimiter:
    """Redis-backed sliding token bucket rate limiter dependency."""

    def __init__(self, times: int = 100, seconds: int = 60) -> None:
        self.times = times
        self.seconds = seconds

    async def __call__(
        self,
        request: Request,
        api_key: str = Depends(get_api_key),
    ) -> None:
        """Enforce per-key request quota using Redis."""
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        bucket_key = f"ratelimit:{api_key}:{client_host}:{int(time.time() // self.seconds)}"
        client = Redis.from_url(settings.redis_url, decode_responses=True)
        try:
            count = await client.incr(bucket_key)
            if count == 1:
                await client.expire(bucket_key, self.seconds)
            if count > self.times:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded",
                )
        except HTTPException:
            raise
        except Exception:
            return None
        finally:
            await client.aclose()
