import time
from datetime import UTC, datetime

from app.core.logging import get_logger
from app.services.kafka_producer import kafka_producer
from app.workers.celery_app import celery_app
from app.workers.metrics import DETECTION_LATENCY, DETECTIONS_TOTAL

logger = get_logger(__name__)

TRACKED_ZEEK_NOTES = {
    "SSL::Invalid_Server_Cert",
    "HTTP::SQL_Injection",
    "DNS::Tunneling",
}


def _parse_ts(ts_raw: object) -> datetime:
    if isinstance(ts_raw, (int, float)):
        return datetime.fromtimestamp(float(ts_raw), tz=UTC)
    if isinstance(ts_raw, str):
        try:
            return datetime.fromtimestamp(float(ts_raw), tz=UTC)
        except ValueError:
            parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="signature",
    name="app.workers.signature.zeek_consumer.process_zeek_notice",
)  # type: ignore[untyped-decorator]
def process_zeek_notice(self: object, messages: list[dict[str, object]]) -> int:
    """Transform Zeek notice.log records into normalized alerts on 'alerts.raw'."""
    alerts: list[dict[str, object]] = []
    with DETECTION_LATENCY.labels(source="signature").time():
        for msg in messages:
            note = str(msg.get("note", ""))
            if note not in TRACKED_ZEEK_NOTES:
                continue
            t0 = time.perf_counter()
            flow_id = msg.get("flow_id", msg.get("uid"))
            score = 60.0
            alerts.append(
                {
                    "ts": _parse_ts(msg.get("ts")).isoformat(),
                    "flow_id": flow_id,
                    "src_ip": str(msg.get("id.orig_h", msg.get("src_ip", ""))),
                    "dst_ip": str(msg.get("id.resp_h", msg.get("dst_ip", ""))),
                    "src_port": msg.get("id.orig_p", msg.get("src_port")),
                    "dst_port": msg.get("id.resp_p", msg.get("dst_port")),
                    "proto": str(msg.get("proto", "tcp")).lower(),
                    "source": "suricata",
                    "rule_id": f"zeek:{note}",
                    "rule_name": str(msg.get("msg", note)),
                    "signature_score": score,
                    "threat_score": score,
                    "severity": "medium",
                    "mitre_technique_ids": [],
                    "explanation": {
                        "zeek": {
                            "note": note,
                            "sub": msg.get("sub"),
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
        if alerts:
            kafka_producer.send_batch_sync("alerts.raw", alerts)
    DETECTIONS_TOTAL.labels(source="signature").inc(len(alerts))
    return len(alerts)
