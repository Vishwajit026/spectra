import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import Pagination, TimeRange, get_db, get_pagination, get_time_range
from app.core.config import get_settings
from app.core.demo_store import demo_store
from app.core.security import decode_api_key, get_api_key
from app.db.repositories.alert_repo import AlertRepository
from app.schemas.alert import AlertRead, AlertSearchResponse, AlertStatusUpdate

alerts_router = APIRouter()


@alerts_router.get("", response_model=AlertSearchResponse, summary="List and filter threat alerts")
async def list_alerts(
    db: AsyncSession = Depends(get_db),
    pagination: Pagination = Depends(get_pagination),
    time_range: TimeRange = Depends(get_time_range),
    src_ip: str | None = Query(None),
    dst_ip: str | None = Query(None),
    source: str | None = Query(None),
    severity: str | None = Query(None),
    mitre_technique: str | None = Query(None),
    alert_status: str | None = Query(None, alias="status"),
    min_score: float | None = Query(None, ge=0, le=100),
) -> AlertSearchResponse:
    """Search alerts with filters and pagination."""
    if get_settings().local_demo_mode:
        return demo_store.list_alerts(
            limit=pagination.limit,
            offset=pagination.offset,
            source=source,
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            status=alert_status,
        )
    repo = AlertRepository(db)
    items, total = await repo.search(
        src_ip=src_ip,
        dst_ip=dst_ip,
        ts_from=time_range.ts_from,
        ts_to=time_range.ts_to,
        source=source,
        severity=severity,
        mitre_technique=mitre_technique,
        status=alert_status,
        min_score=min_score,
        limit=pagination.limit,
        offset=pagination.offset,
    )
    return AlertSearchResponse(
        items=[AlertRead.model_validate(item) for item in items],
        total=total,
        limit=pagination.limit,
        offset=pagination.offset,
    )


@alerts_router.get(
    "/stream",
    summary="Stream live alerts, asset updates, and model metrics via SSE",
)
async def stream_alerts(
    request: Request,
    api_key: str | None = Query(None, description="API key for EventSource clients"),
) -> StreamingResponse:
    """Server-Sent Events endpoint multiplexed across Redis pub/sub channels."""
    token = api_key or request.headers.get("X-API-Key")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    decode_api_key(token)
    settings = get_settings()
    event_map = {
        "alerts:new": "alert",
        "assets:updated": "asset_update",
        "models:metrics": "model_metric",
    }

    async def event_generator() -> AsyncIterator[str]:
        connected_payload = json.dumps({"ts": datetime.now(UTC).isoformat()})
        yield f"event: connected\ndata: {connected_payload}\n\n"

        if settings.local_demo_mode:
            while not await request.is_disconnected():
                await asyncio.sleep(4)
                if await request.is_disconnected():
                    break
                alert_evt, asset_evt, metric_evt = demo_store.next_live_event()
                yield f"event: alert\ndata: {json.dumps(alert_evt)}\n\n"
                yield f"event: asset_update\ndata: {json.dumps(asset_evt)}\n\n"
                yield f"event: model_metric\ndata: {json.dumps(metric_evt)}\n\n"
            return

        client = Redis.from_url(settings.redis_url)
        pubsub = client.pubsub()
        subscribed = False
        try:
            await pubsub.subscribe("alerts:new", "assets:updated", "models:metrics")
            subscribed = True
            async for msg in pubsub.listen():
                if msg.get("type") == "message":
                    raw_ch = msg.get("channel")
                    channel = raw_ch.decode("utf-8") if isinstance(raw_ch, bytes) else str(raw_ch)
                    raw_data = msg.get("data")
                    data = (
                        raw_data.decode("utf-8")
                        if isinstance(raw_data, bytes)
                        else str(raw_data)
                    )
                    event_name = event_map.get(channel, "message")
                    yield f"event: {event_name}\ndata: {data}\n\n"
                if await request.is_disconnected():
                    break
        except (OSError, RedisError):
            while not await request.is_disconnected():
                yield ": keepalive\n\n"
                await asyncio.sleep(15)
        finally:
            if subscribed:
                await pubsub.unsubscribe("alerts:new", "assets:updated", "models:metrics")
            await client.aclose()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@alerts_router.get("/stats/timeline", summary="Get time-bucketed alert counts")
async def timeline_stats(
    ts_from: datetime = Query(...),
    ts_to: datetime = Query(...),
    interval: str = Query("1h", pattern="^(1m|5m|15m|1h|6h|1d)$"),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, object]]:
    """Aggregate alert counts across TimescaleDB time buckets."""
    if get_settings().local_demo_mode:
        return demo_store.timeline_stats()
    interval_map = {
        "1m": "1 minute",
        "5m": "5 minutes",
        "15m": "15 minutes",
        "1h": "1 hour",
        "6h": "6 hours",
        "1d": "1 day",
    }
    return await AlertRepository(db).get_timeline_stats(
        ts_from, ts_to, interval_map.get(interval, "1 hour")
    )


@alerts_router.get("/{alert_id}", response_model=AlertRead, summary="Get alert by ID")
async def get_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
) -> AlertRead:
    """Retrieve a single alert by ID."""
    if get_settings().local_demo_mode:
        demo_alert = demo_store.get_alert(alert_id)
        if demo_alert is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
        return demo_alert
    alert = await AlertRepository(db).get_by_id(alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return AlertRead.model_validate(alert)


@alerts_router.patch("/{alert_id}/status", response_model=AlertRead, summary="Update alert status")
async def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: AsyncSession = Depends(get_db),
    _api_key: str = Depends(get_api_key),
) -> AlertRead:
    """Update status, assignee, and notes for an alert."""
    if get_settings().local_demo_mode:
        updated_demo = demo_store.update_alert_status(alert_id, payload)
        if updated_demo is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
        return updated_demo
    repo = AlertRepository(db)
    existing = await repo.get_by_id(alert_id)
    if existing is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    await repo.update_status(alert_id, payload.status, payload.assignee, payload.notes)
    updated = await repo.get_by_id(alert_id)
    return AlertRead.model_validate(updated)
