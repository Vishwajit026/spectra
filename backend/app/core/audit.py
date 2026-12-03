from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, cast

from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


async def audit_log(
    action: str,
    resource: str,
    resource_id: str | None,
    user_id: str,
    details: dict[str, Any] | None = None,
    redis_client: Any | None = None,
) -> str | None:
    """Append an immutable audit entry to the Redis 'audit:log' stream."""
    entry: dict[str, str] = {
        "ts": datetime.now(UTC).isoformat(),
        "action": action,
        "resource": resource,
        "resource_id": resource_id or "",
        "user_id": user_id,
        "details": json.dumps(details or {}, default=str),
    }
    own_client = redis_client is None
    client = redis_client or Redis.from_url(get_settings().redis_url, decode_responses=True)
    try:
        stream_id = await client.xadd("audit:log", cast(Any, entry))
        return str(stream_id)
    except Exception as exc:
        logger.warning("audit_log_failed", action=action, resource=resource, error=str(exc))
        return None
    finally:
        if own_client:
            await client.aclose()
