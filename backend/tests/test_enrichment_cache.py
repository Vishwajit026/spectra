from unittest.mock import MagicMock

from app.enrichment.cache import ENRICHMENT_TTL, EnrichmentCache
from app.enrichment.geoip import get_geoip_cached


def test_enrichment_cache_hit_and_ttl() -> None:
    store: dict[str, str] = {}
    ttl_recorded: dict[str, int] = {}

    mock_redis = MagicMock()
    mock_redis.get.side_effect = lambda k: store.get(k)

    def _setex(k: str, ttl: int, val: str) -> None:
        store[k] = val
        ttl_recorded[k] = ttl

    mock_redis.setex.side_effect = _setex
    cache = EnrichmentCache(client=mock_redis)

    first = get_geoip_cached("8.8.4.4", cache=cache)
    assert first["country"] == "US"
    assert "enrich:geoip:8.8.4.4" in store
    assert ttl_recorded["enrich:geoip:8.8.4.4"] == ENRICHMENT_TTL["geoip"]

    second = get_geoip_cached("8.8.4.4", cache=cache)
    assert second == first
    assert mock_redis.get.call_count == 2
    assert mock_redis.setex.call_count == 1
