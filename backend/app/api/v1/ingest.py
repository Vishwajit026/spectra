from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.security import RateLimiter, get_api_key
from app.schemas.ingest import EVEEvent
from app.services.kafka_producer import kafka_producer

ingest_router = APIRouter()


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
    _ = (background_tasks, db, api_key)
    serialized: list[dict[str, object]] = [
        item.model_dump(mode="json") for item in payload
    ]
    await kafka_producer.send_batch("suricata.eve", serialized)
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
