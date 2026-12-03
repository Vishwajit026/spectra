import time
from datetime import UTC, datetime

from app.core.logging import get_logger
from app.services.kafka_producer import kafka_producer
from app.workers.celery_app import celery_app
from app.workers.metrics import DETECTION_LATENCY, DETECTIONS_TOTAL

logger = get_logger(__name__)


def _parse_iso(ts_raw: object) -> datetime:
    if isinstance(ts_raw, str):
        parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


def map_severity(suricata_sev: int) -> str:
    """Map Suricata numeric severity (1=high..4=info) to Spectra severity."""
    mapping = {1: "critical", 2: "high", 3: "medium", 4: "low"}
    return mapping.get(suricata_sev, "info")


def map_severity_to_score(suricata_sev: int) -> float:
    """Map Suricata numeric severity to 0-100 threat score."""
    mapping = {1: 90.0, 2: 75.0, 3: 50.0, 4: 25.0}
    return mapping.get(suricata_sev, 10.0)


def extract_mitre(metadata: dict[str, object]) -> list[str]:
    """Extract MITRE ATT&CK technique IDs from Suricata alert metadata."""
    raw = metadata.get("mitre_technique_id")
    if isinstance(raw, list):
        return [str(item) for item in raw]
    return []


def _transform_eve_alerts(messages: list[dict[str, object]]) -> list[dict[str, object]]:
    alerts: list[dict[str, object]] = []
    for msg in messages:
        if msg.get("event_type") != "alert":
            continue
        t0 = time.perf_counter()
        alert_raw = msg.get("alert")
        alert_block = alert_raw if isinstance(alert_raw, dict) else {}
        sev_num = int(str(alert_block.get("severity", 3)))
        metadata_raw = alert_block.get("metadata")
        metadata = metadata_raw if isinstance(metadata_raw, dict) else {}
        score = map_severity_to_score(sev_num)
        flow_id = msg.get("flow_id")
        alerts.append(
            {
                "ts": _parse_iso(msg.get("timestamp")).isoformat(),
                "flow_id": flow_id,
                "src_ip": str(msg.get("src_ip", "")),
                "dst_ip": str(msg.get("dest_ip", "")),
                "src_port": msg.get("src_port"),
                "dst_port": msg.get("dest_port"),
                "proto": str(msg.get("proto", "")).lower(),
                "source": "suricata",
                "rule_id": str(alert_block.get("signature_id", "")),
                "rule_name": str(alert_block.get("signature", "")),
                "signature_score": score,
                "threat_score": score,
                "severity": map_severity(sev_num),
                "mitre_technique_ids": extract_mitre(metadata),
                "explanation": {
                    "suricata": {
                        "category": str(alert_block.get("category", "")),
                        "severity": sev_num,
                    }
                },
            }
        )
        logger.info(
            "flow_scored",
            flow_id=flow_id,
            source="suricata",
            score=score,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )
    return alerts


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="signature",
    name="app.workers.signature.suricata_consumer.process_suricata_eve",
)  # type: ignore[untyped-decorator]
def process_suricata_eve(self: object, messages: list[dict[str, object]]) -> int:
    """Transform Suricata EVE alert events into normalized alerts on 'alerts.raw'."""
    with DETECTION_LATENCY.labels(source="signature").time():
        alerts = _transform_eve_alerts(messages)
        if alerts:
            kafka_producer.send_batch_sync("alerts.raw", alerts)
    DETECTIONS_TOTAL.labels(source="signature").inc(len(alerts))
    return len(alerts)


@celery_app.task(
    name="app.workers.signature.suricata_consumer.process_suricata_alerts",
    queue="signature",
)  # type: ignore[untyped-decorator]
def process_suricata_alerts(messages: list[dict[str, object]]) -> int:
    """Backward-compatible alias for Suricata EVE alert processing."""
    with DETECTION_LATENCY.labels(source="signature").time():
        alerts = _transform_eve_alerts(messages)
        if alerts:
            kafka_producer.send_batch_sync("alerts.raw", alerts)
    DETECTIONS_TOTAL.labels(source="signature").inc(len(alerts))
    return len(alerts)
