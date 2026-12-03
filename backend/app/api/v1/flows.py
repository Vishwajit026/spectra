from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import Pagination, TimeRange, get_db, get_pagination, get_time_range
from app.core.config import get_settings
from app.core.demo_store import demo_store
from app.db.repositories.flow_repo import FlowRepository
from app.schemas.flow import FlowRead, FlowSearchResponse

flows_router = APIRouter()


@flows_router.get("", response_model=FlowSearchResponse, summary="List network flows")
async def list_flows(
    db: AsyncSession = Depends(get_db),
    pagination: Pagination = Depends(get_pagination),
    time_range: TimeRange = Depends(get_time_range),
    src_ip: str | None = Query(None),
    dst_ip: str | None = Query(None),
    proto: str | None = Query(None),
    min_threat_score: float | None = Query(None, ge=0, le=100),
) -> FlowSearchResponse:
    """Search network flows with filters and pagination."""
    if get_settings().local_demo_mode:
        return demo_store.list_flows(limit=pagination.limit, offset=pagination.offset)
    repo = FlowRepository(db)
    items, total = await repo.search(
        src_ip=src_ip,
        dst_ip=dst_ip,
        ts_from=time_range.ts_from,
        ts_to=time_range.ts_to,
        proto=proto,
        min_threat_score=min_threat_score,
        limit=pagination.limit,
        offset=pagination.offset,
    )
    return FlowSearchResponse(
        items=[FlowRead.model_validate(item) for item in items],
        total=total,
        limit=pagination.limit,
        offset=pagination.offset,
    )


@flows_router.get("/{flow_id}", response_model=FlowRead, summary="Get flow by ID")
async def get_flow(
    flow_id: int,
    db: AsyncSession = Depends(get_db),
) -> FlowRead:
    """Retrieve a single network flow by ID."""
    flow = await FlowRepository(db).get_by_id(flow_id)
    if flow is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow not found")
    return FlowRead.model_validate(flow)
