from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from typing import Any, TypeVar

from app.core.logging import get_logger
from app.enrichment.asn import enrich_asn
from app.enrichment.cache import EnrichmentCache
from app.enrichment.geoip import enrich_geoip
from app.enrichment.ja3 import enrich_ja3
from app.enrichment.mitre import infer_mitre_techniques
from app.enrichment.threat_intel import enrich_threat_intel

logger = get_logger(__name__)
T = TypeVar("T")


async def _with_timeout(coro: Awaitable[T], default: T, timeout_sec: float = 2.0) -> T:
    try:
        return await asyncio.wait_for(coro, timeout=timeout_sec)
    except Exception as exc:
        logger.warning("enrichment_step_failed", error=str(exc))
        return default


async def enrich_alert(
    alert: dict[str, Any],
    cache: EnrichmentCache | None = None,
) -> dict[str, Any]:
    """Run all async enrichers with 2s per-enricher timeout and attach results."""
    src_ip = str(alert.get("src_ip", ""))
    dst_ip = str(alert.get("dst_ip", ""))

    geoip, asn, ja3, intel, mitre = await asyncio.gather(
        _with_timeout(enrich_geoip(src_ip, dst_ip, cache=cache), {}),
        _with_timeout(enrich_asn(src_ip, dst_ip, cache=cache), {}),
        _with_timeout(enrich_ja3(alert, cache=cache), {}),
        _with_timeout(enrich_threat_intel(src_ip, dst_ip, cache=cache), {}),
        _with_timeout(infer_mitre_techniques(alert), []),
    )

    enrichment_payload: dict[str, Any] = {
        "geoip": geoip,
        "asn": asn,
        "ja3": ja3,
        "threat_intel": intel,
        "mitre_inferred": mitre,
    }

    alert["enrichment"] = enrichment_payload
    expl = alert.get("explanation")
    if isinstance(expl, dict):
        expl["enrichment"] = enrichment_payload
    else:
        alert["explanation"] = {"enrichment": enrichment_payload}

    if mitre:
        existing = alert.get("mitre_technique_ids")
        merged = list(dict.fromkeys((list(existing) if isinstance(existing, list) else []) + mitre))
        alert["mitre_technique_ids"] = merged

    return alert
