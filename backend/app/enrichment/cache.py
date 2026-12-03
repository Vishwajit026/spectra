from __future__ import annotations

import json
import os
from typing import Any, cast

import redis

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

ENRICHMENT_TTL: dict[str, int] = {
    "geoip": int(os.getenv("ENRICHMENT_TTL_GEOIP", str(86400))),
    "asn": int(os.getenv("ENRICHMENT_TTL_ASN", str(86400))),
    "ja3": int(os.getenv("ENRICHMENT_TTL_JA3", str(86400 * 7))),
    "threat_intel": int(os.getenv("ENRICHMENT_TTL_THREAT_INTEL", "3600")),
}


class EnrichmentCache:
    """Redis-backed cache with 'enrich:' key prefix and configurable TTLs."""

    def __init__(self, client: Any | None = None) -> None:
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            settings = get_settings()
            self._client = redis.from_url(settings.redis_url, decode_responses=True)
        return self._client

    def get_json(self, key: str) -> dict[str, Any] | None:
        """Fetch JSON object from Redis by key, returning None on miss or error."""
        full_key = key if key.startswith("enrich:") else f"enrich:{key}"
        try:
            raw = self._get_client().get(full_key)
            if not raw:
                return None
            parsed = json.loads(raw)
            return cast(dict[str, Any], parsed) if isinstance(parsed, dict) else None
        except Exception as exc:
            logger.debug("enrichment_cache_get_failed", key=full_key, error=str(exc))
            return None

    def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        """Store JSON object in Redis with TTL."""
        full_key = key if key.startswith("enrich:") else f"enrich:{key}"
        try:
            self._get_client().setex(full_key, ttl_seconds, json.dumps(value))
        except Exception as exc:
            logger.debug("enrichment_cache_set_failed", key=full_key, error=str(exc))


default_cache = EnrichmentCache()
