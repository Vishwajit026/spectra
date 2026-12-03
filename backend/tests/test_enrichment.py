from unittest.mock import AsyncMock, MagicMock, patch

from app.enrichment.cache import EnrichmentCache
from app.enrichment.mitre import infer_mitre_techniques
from app.enrichment.pipeline import enrich_alert


async def test_enrichment_pipeline_adds_all_sections() -> None:
    mock_redis = MagicMock()
    mock_redis.get.return_value = None
    cache = EnrichmentCache(client=mock_redis)

    alert = {
        "id": 1,
        "src_ip": "10.0.0.5",
        "dst_ip": "8.8.8.8",
        "src_port": 54321,
        "dst_port": 445,
        "proto": "tcp",
        "ja3": "51c64c77e60f3980eea90869b68c58a8",
        "mitre_technique_ids": [],
        "explanation": {"unsupervised": {"percentile": 99.0}},
    }

    enriched = await enrich_alert(alert, cache=cache)
    assert enriched["enrichment"]["geoip"]["src"]["country"] == "LOCAL"
    assert enriched["enrichment"]["geoip"]["dst"]["country"] == "US"
    assert enriched["enrichment"]["asn"]["dst"]["asn"] == 15169
    assert enriched["enrichment"]["ja3"]["malware_family"] == "Cobalt Strike"
    assert "T1021.002" in enriched["enrichment"]["mitre_inferred"]
    assert "T1595.001" in enriched["enrichment"]["mitre_inferred"]


async def test_enrichment_mitre_port_and_icmp() -> None:
    techs = await infer_mitre_techniques({"dst_port": 3389, "proto": "icmp"})
    assert "T1021.001" in techs
    assert "T1046" in techs


async def test_enrichment_timeout_resilience() -> None:
    async def slow_lookup(*_args: object, **_kwargs: object) -> dict[str, object]:
        raise TimeoutError("timed out")

    with patch("app.enrichment.pipeline.enrich_threat_intel", AsyncMock(side_effect=slow_lookup)):
        enriched = await enrich_alert({"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"})
    assert "enrichment" in enriched
    assert enriched["enrichment"]["threat_intel"] == {}
