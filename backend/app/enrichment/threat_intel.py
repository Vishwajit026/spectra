from __future__ import annotations

from typing import Any

from app.enrichment.cache import ENRICHMENT_TTL, EnrichmentCache, default_cache


async def otx_lookup(ip: str) -> dict[str, Any] | None:
    """AlienVault OTX lookup stub (overridden/extended with API key in prod)."""
    _ = ip
    return None


async def abuseipdb_lookup(ip: str) -> dict[str, Any] | None:
    """AbuseIPDB lookup stub (overridden/extended with API key in prod)."""
    _ = ip
    return None


async def custom_feed_lookup(ip: str) -> dict[str, Any] | None:
    """Local threat intel feed lookup stub."""
    _ = ip
    return None


async def enrich_threat_intel(
    src_ip: str,
    dst_ip: str,
    cache: EnrichmentCache | None = None,
) -> dict[str, Any]:
    """Query configured threat intel feeds with Redis caching."""
    store = cache or default_cache
    key = f"enrich:intel:{src_ip}:{dst_ip}"
    cached = store.get_json(key)
    if cached is not None:
        return cached

    results: dict[str, Any] = {}
    for feed in (otx_lookup, abuseipdb_lookup, custom_feed_lookup):
        try:
            res = await feed(src_ip) or await feed(dst_ip)
            if res:
                results[feed.__name__] = res
        except Exception:
            continue

    store.set_json(key, results, ENRICHMENT_TTL["threat_intel"])
    return results
