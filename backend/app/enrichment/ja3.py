from __future__ import annotations

from functools import lru_cache
from typing import Any

from app.enrichment.cache import ENRICHMENT_TTL, EnrichmentCache, default_cache

_KNOWN_MALICIOUS_JA3: dict[str, str] = {
    "e7d705a3286e19ea42f587b344ee6865": "Tor / Generic Proxy",
    "a0e9f5d64349fb13191bc781f81f42e1": "Metasploit / Meterpreter",
    "6734f37431670b3ab4292b8f60f29984": "Trickbot",
    "51c64c77e60f3980eea90869b68c58a8": "Cobalt Strike",
}


@lru_cache(maxsize=10000)
def ja3_lookup(ja3: str, ja3s: str | None = None) -> dict[str, Any]:
    """Lookup JA3/JA3S fingerprint against known malware families."""
    family = _KNOWN_MALICIOUS_JA3.get(ja3.lower())
    return {
        "ja3": ja3,
        "ja3s": ja3s,
        "malicious": family is not None,
        "malware_family": family,
    }


async def enrich_ja3(
    alert: dict[str, Any],
    cache: EnrichmentCache | None = None,
) -> dict[str, Any]:
    """Enrich alert with JA3/JA3S fingerprint intelligence."""
    expl = alert.get("explanation")
    suricata_expl = expl.get("suricata") if isinstance(expl, dict) else {}
    ja3_raw = (
        suricata_expl.get("ja3") if isinstance(suricata_expl, dict) else None
    ) or alert.get("ja3")
    if not ja3_raw:
        return {}

    ja3 = str(ja3_raw)
    ja3s_raw = alert.get("ja3s")
    ja3s = str(ja3s_raw) if ja3s_raw is not None else None

    store = cache or default_cache
    key = f"enrich:ja3:{ja3}"
    cached = store.get_json(key)
    if cached is not None:
        return cached

    result = ja3_lookup(ja3, ja3s)
    store.set_json(key, result, ENRICHMENT_TTL["ja3"])
    return result
