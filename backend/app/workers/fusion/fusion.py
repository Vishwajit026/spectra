import asyncio
from datetime import UTC, datetime

from app.core.database import async_session_factory
from app.db.models.alert import Alert
from app.db.repositories.alert_repo import AlertRepository
from app.workers.celery_app import celery_app
from app.workers.fusion.publisher import publish_alert


def score_to_severity(score: float) -> str:
    """Map numeric threat score (0-100) to severity label."""
    if score >= 90.0:
        return "critical"
    if score >= 70.0:
        return "high"
    if score >= 40.0:
        return "medium"
    if score >= 20.0:
        return "low"
    return "info"


def build_explanation(alert: dict[str, object]) -> dict[str, object]:
    """Build weighted fusion explanation payload."""
    return {
        "fusion_weights": {
            "signature": 0.4,
            "supervised": 0.35,
            "unsupervised": 0.15,
            "graph": 0.1,
        },
        "signals": {
            "signature_score": alert.get("signature_score", 0.0),
            "supervised_score": alert.get("supervised_score", 0.0),
            "unsupervised_score": alert.get("unsupervised_score", 0.0),
            "graph_score": alert.get("graph_score", 0.0),
        },
    }


def _to_float(val: object, default: float = 0.0) -> float:
    if isinstance(val, (int, float, str)):
        return float(val)
    return default


def _parse_ts(val: object) -> datetime:
    if isinstance(val, datetime):
        return val.astimezone(UTC) if val.tzinfo else val.replace(tzinfo=UTC)
    if isinstance(val, str):
        parsed = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


async def save_alerts_batch(fused_alerts: list[dict[str, object]]) -> int:
    """Persist fused alerts batch into TimescaleDB alerts hypertable."""
    if not fused_alerts:
        return 0
    async with async_session_factory() as session:
        repo = AlertRepository(session)
        models = [
            Alert(
                ts=_parse_ts(item.get("ts")),
                src_ip=str(item.get("src_ip", "")),
                dst_ip=str(item.get("dst_ip", "")),
                proto=str(item.get("proto", "")),
                source=str(item.get("source", "fusion")),
                rule_id=str(item["rule_id"]) if item.get("rule_id") is not None else None,
                rule_name=str(item["rule_name"]) if item.get("rule_name") is not None else None,
                threat_score=_to_float(item.get("threat_score")),
                confidence=_to_float(item.get("confidence")),
                severity=str(item.get("severity", "info")),
                explanation=item.get("explanation")
                if isinstance(item.get("explanation"), dict)
                else {},
            )
            for item in fused_alerts
        ]
        return await repo.create_batch(models)


@celery_app.task(name="app.workers.fusion.fusion.fuse_alerts")  # type: ignore[untyped-decorator]
def fuse_alerts(raw_alerts: list[dict[str, object]]) -> list[dict[str, object]]:
    """Compute weighted ensemble score and publish fused alerts to SSE."""
    fused: list[dict[str, object]] = []
    for raw in raw_alerts:
        alert = dict(raw)
        sig_score = _to_float(alert.get("signature_score"))
        sup_score = _to_float(alert.get("supervised_score"))
        unsup_score = _to_float(alert.get("unsupervised_score"))
        graph_score = _to_float(alert.get("graph_score"))

        threat_score = (
            0.4 * sig_score + 0.35 * sup_score + 0.15 * unsup_score + 0.1 * graph_score
        )
        alert["threat_score"] = round(threat_score, 1)
        alert["confidence"] = round(max(sig_score, sup_score, unsup_score, graph_score) / 100.0, 2)
        alert["severity"] = score_to_severity(threat_score)
        alert["explanation"] = build_explanation(alert)
        fused.append(alert)

    if fused:
        asyncio.run(save_alerts_batch(fused))
        for item in fused:
            publish_alert.delay(item)
    return fused
