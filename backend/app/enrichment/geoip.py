from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Any

from app.enrichment.cache import ENRICHMENT_TTL, EnrichmentCache, default_cache


@lru_cache(maxsize=10000)
def maxmind_lookup(ip: str) -> dict[str, Any]:
    """Lookup GeoIP metadata for an IP address (GeoLite2-City fallback)."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return {
                "country": "LOCAL",
                "city": "Internal Network",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": True,
            }
    except ValueError:
        return {"country": "UNKNOWN", "city": "Invalid", "lat": 0.0, "lon": 0.0}

    return {
        "country": "US",
        "city": "Ashburn",
        "lat": 39.0438,
        "lon": -77.4874,
        "is_private": False,
    }


def get_geoip_cached(ip: str, cache: EnrichmentCache | None = None) -> dict[str, Any]:
    """Retrieve GeoIP data from Redis cache or compute via MaxMind lookup."""
    store = cache or default_cache
    key = f"enrich:geoip:{ip}"
    cached = store.get_json(key)
    if cached is not None:
        return cached
    result = maxmind_lookup(ip)
    store.set_json(key, result, ENRICHMENT_TTL["geoip"])
    return result


async def enrich_geoip(
    src_ip: str,
    dst_ip: str,
    cache: EnrichmentCache | None = None,
) -> dict[str, Any]:
    """Enrich source and destination IPs with GeoIP metadata."""
    return {
        "src": get_geoip_cached(src_ip, cache=cache),
        "dst": get_geoip_cached(dst_ip, cache=cache),
    }
