from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import Pagination, get_db, get_pagination
from app.core.config import get_settings
from app.core.demo_store import demo_store
from app.db.repositories.alert_repo import AlertRepository
from app.db.repositories.asset_repo import AssetRepository
from app.schemas.alert import AlertRead
from app.schemas.asset import AssetDetail, AssetRead, AssetSearchResponse

assets_router = APIRouter()


@assets_router.get("", response_model=AssetSearchResponse, summary="List network assets")
async def list_assets(
    db: AsyncSession = Depends(get_db),
    pagination: Pagination = Depends(get_pagination),
    query: str | None = Query(None),
    asset_type: str | None = Query(None),
    is_malicious: bool | None = Query(None),
) -> AssetSearchResponse:
    """Search network assets with optional filters."""
    if get_settings().local_demo_mode:
        return demo_store.list_assets(limit=pagination.limit, offset=pagination.offset)
    repo = AssetRepository(db)
    items, total = await repo.search(
        query=query,
        asset_type=asset_type,
        is_malicious=is_malicious,
        limit=pagination.limit,
        offset=pagination.offset,
    )
    return AssetSearchResponse(
        items=[AssetRead.model_validate(item) for item in items],
        total=total,
        limit=pagination.limit,
        offset=pagination.offset,
    )


@assets_router.get("/{ip}", response_model=AssetDetail, summary="Get asset detail by IP")
async def get_asset(
    ip: str,
    db: AsyncSession = Depends(get_db),
) -> AssetDetail:
    """Retrieve a single asset augmented with alert count and recent alerts."""
    if get_settings().local_demo_mode:
        demo_asset = demo_store.get_asset(ip)
        if demo_asset is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        return demo_asset
    asset = await AssetRepository(db).get_by_ip(ip)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    alert_repo = AlertRepository(db)
    alert_count = await alert_repo.count_by_ip(ip)
    recent_alerts = await alert_repo.get_recent_by_ip(ip, limit=10)
    base_data = AssetRead.model_validate(asset).model_dump()
    return AssetDetail(
        **base_data,
        alert_count=alert_count,
        recent_alerts=[AlertRead.model_validate(a) for a in recent_alerts],
    )
