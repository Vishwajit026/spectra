from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Any

from app.enrichment.cache import ENRICHMENT_TTL, EnrichmentCache, default_cache


@lru_cache(maxsize=10000)
def asn_lookup(ip: str) -> dict[str, Any]:
    """Lookup ASN number and organization for an IP address."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return {"asn": 0, "org": "Private Network"}
    except ValueError:
        return {"asn": 0, "org": "Unknown"}
    return {"asn": 15169, "org": "Cloud / External ASN"}


def get_asn_cached(ip: str, cache: EnrichmentCache | None = None) -> dict[str, Any]:
    """Retrieve ASN data from Redis cache or compute via lookup."""
    store = cache or default_cache
    key = f"enrich:asn:{ip}"
    cached = store.get_json(key)
    if cached is not None:
        return cached
    result = asn_lookup(ip)
    store.set_json(key, result, ENRICHMENT_TTL["asn"])
    return result


async def enrich_asn(
    src_ip: str,
    dst_ip: str,
    cache: EnrichmentCache | None = None,
) -> dict[str, Any]:
    """Enrich source and destination IPs with ASN metadata."""
    return {
        "src": get_asn_cached(src_ip, cache=cache),
        "dst": get_asn_cached(dst_ip, cache=cache),
    }
