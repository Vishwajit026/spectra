from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.security import RateLimiter, get_api_key
from app.schemas.ingest import EVEEvent
from app.services.kafka_producer import kafka_producer
from app.workers.fusion.consumer import fuse_alerts
from app.workers.ingest.flow_writer import flush_flows, parse_eve_messages
from app.workers.signature.suricata_consumer import _transform_eve_alerts

ingest_router = APIRouter()


def _dispatch_eve_pipeline(serialized: list[dict[str, object]]) -> None:
    """Fan out ingested EVE events to Celery ingestion, detection, and fusion queues."""
    try:
        flows, raw_alerts = parse_eve_messages(serialized)
        if flows:
            flush_flows.delay(flows)
        sig_alerts = _transform_eve_alerts(raw_alerts) if raw_alerts else []
        if sig_alerts:
            fuse_alerts.delay(sig_alerts)
    except Exception:
        pass


@ingest_router.post(
    "/eve",
    status_code=202,
    summary="Ingest Suricata EVE JSON events",
    dependencies=[Depends(RateLimiter(times=100, seconds=60))],
)
async def ingest_eve(
    payload: list[EVEEvent],
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    api_key: str = Depends(get_api_key),
) -> dict[str, int]:
    """Accept Suricata EVE events and push them to Kafka topic 'suricata.eve'."""
    _ = (db, api_key)
    serialized: list[dict[str, object]] = [
        item.model_dump(mode="json") for item in payload
    ]
    await kafka_producer.send_batch("suricata.eve", serialized)
    background_tasks.add_task(_dispatch_eve_pipeline, serialized)
    return {"accepted": len(payload)}


@ingest_router.post(
    "/zeek/{log_type}",
    status_code=202,
    summary="Ingest Zeek network logs",
    dependencies=[Depends(RateLimiter(times=100, seconds=60))],
)
async def ingest_zeek(
    log_type: Literal["conn", "ssl", "dns", "http", "ssh", "ftp"],
    payload: list[dict[str, object]],
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    api_key: str = Depends(get_api_key),
) -> dict[str, int | str]:
    """Accept Zeek logs (conn, ssl, dns, http, ssh, ftp) and push to 'zeek.{log_type}'."""
    _ = (background_tasks, db, api_key)
    topic = f"zeek.{log_type}"
    await kafka_producer.send_batch(topic, payload)
    return {"accepted": len(payload), "topic": topic}
