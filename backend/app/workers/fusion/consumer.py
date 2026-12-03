from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from kafka import KafkaConsumer

from app.core.config import get_settings
from app.core.logging import get_logger
from app.enrichment.pipeline import enrich_alert
from app.services.kafka_producer import kafka_producer
from app.workers.celery_app import celery_app
from app.workers.fusion.fusion import save_alerts_batch, score_to_severity
from app.workers.fusion.fusion_v2 import fuse_alerts_v2
from app.workers.fusion.publisher import publish_alert
from app.workers.metrics import DETECTION_LATENCY, DETECTIONS_TOTAL

logger = get_logger(__name__)

FUSION_WEIGHTS: dict[str, float] = {
    "suricata": 0.4,
    "supervised": 0.35,
    "unsupervised": 0.15,
    "graph": 0.1,
}

_SCORE_FIELDS: dict[str, str] = {
    "suricata": "signature_score",
    "supervised": "supervised_score",
    "unsupervised": "unsupervised_score",
    "graph": "graph_score",
}


def _to_float(val: object, default: float = 0.0) -> float:
    if isinstance(val, (int, float, str)) and not isinstance(val, bool):
        try:
            return float(val)
        except ValueError:
            return default
    return default


def fuse_alert_group(flow_key: object, alerts: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine multi-engine raw alerts for a single flow into one fused alert."""
    t0 = time.perf_counter()
    engine_scores: dict[str, float] = {}
    merged_explanation: dict[str, Any] = {}
    all_techniques: list[str] = []

    for alert in alerts:
        for engine, score_field in _SCORE_FIELDS.items():
            if score_field in alert:
                engine_scores[engine] = max(
                    engine_scores.get(engine, 0.0),
                    _to_float(alert.get(score_field)),
                )
        expl = alert.get("explanation")
        if isinstance(expl, dict):
            merged_explanation.update(expl)
        techniques = alert.get("mitre_technique_ids")
        if isinstance(techniques, list):
            for tech in techniques:
                tech_str = str(tech)
                if tech_str not in all_techniques:
                    all_techniques.append(tech_str)

    score = min(
        100.0,
        sum(engine_scores.get(engine, 0.0) * weight for engine, weight in FUSION_WEIGHTS.items()),
    )
    threat_score = round(score, 1)
    max_conf = max((_to_float(a.get("confidence")) for a in alerts), default=0.0)
    confidence = round(max(max_conf, threat_score / 100.0), 2)
    flow_id = alerts[0].get("flow_id", flow_key)

    logger.info(
        "flow_scored",
        flow_id=flow_id,
        source="fusion",
        score=threat_score,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
    )

    return {
        "ts": max(str(a.get("ts", "")) for a in alerts),
        "flow_id": flow_id,
        "src_ip": str(alerts[0].get("src_ip", "")),
        "dst_ip": str(alerts[0].get("dst_ip", "")),
        "src_port": alerts[0].get("src_port"),
        "dst_port": alerts[0].get("dst_port"),
        "proto": str(alerts[0].get("proto", "tcp")).lower(),
        "source": "fusion",
        "rule_id": "fusion:ensemble",
        "rule_name": "Multi-Engine Fusion",
        "threat_score": threat_score,
        "confidence": confidence,
        "severity": score_to_severity(threat_score),
        "mitre_technique_ids": all_techniques,
        "explanation": merged_explanation,
    }


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="fusion",
    name="app.workers.fusion.consumer.fuse_alerts",
)  # type: ignore[untyped-decorator]
def fuse_alerts(self: object, messages: list[dict[str, Any]]) -> int:
    """Consume 'alerts.raw' -> Fusion v2 -> enrich -> persist + SSE publish + 'alerts.fused'."""
    if not messages:
        return 0

    with DETECTION_LATENCY.labels(source="fusion").time():
        fused = fuse_alerts_v2(messages)
        enriched = [asyncio.run(enrich_alert(alert)) for alert in fused]
        if enriched:
            asyncio.run(save_alerts_batch(enriched))
            for item in enriched:
                publish_alert.delay(item)
            kafka_producer.send_batch_sync("alerts.fused", enriched)

    DETECTIONS_TOTAL.labels(source="fusion").inc(len(enriched))
    return len(enriched)


def consume_alerts_raw_batch(max_batches: int | None = None) -> int:
    """Consume batches from Kafka 'alerts.raw' and dispatch to fusion task."""
    settings = get_settings()
    batch_size = min(1000, max(100, settings.ingest_batch_size))
    consumer = KafkaConsumer(
        "alerts.raw",
        bootstrap_servers=settings.kafka_bootstrap_servers,
        group_id=f"{settings.kafka_consumer_group}-fusion",
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        auto_offset_reset="latest",
        enable_auto_commit=True,
        max_poll_records=batch_size,
    )
    processed = 0
    batches = 0
    try:
        while max_batches is None or batches < max_batches:
            records = consumer.poll(timeout_ms=1000, max_records=batch_size)
            batch: list[dict[str, Any]] = []
            for msgs in records.values():
                for msg in msgs:
                    if isinstance(msg.value, dict):
                        batch.append(msg.value)
            if batch:
                processed += int(fuse_alerts(batch))
            batches += 1
    finally:
        consumer.close()
    return processed
