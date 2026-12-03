from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.alert import AlertRead


class AssetBase(BaseModel):
    """Base schema for network assets."""

    model_config = ConfigDict(from_attributes=True)

    ip: str
    first_seen: datetime
    last_seen: datetime
    hostname: str | None = None
    mac: str | None = None
    os: str | None = None
    asset_type: str | None = None
    criticality: int = 1
    tags: list[str] = Field(default_factory=list)
    avg_daily_connections: float = 0.0
    avg_daily_bytes: float = 0.0
    common_ports: list[int] = Field(default_factory=list)
    common_protocols: list[str] = Field(default_factory=list)
    threat_score: float = 0.0
    is_malicious: bool = False
    intel_sources: list[str] = Field(default_factory=list)


class AssetCreate(AssetBase):
    """Schema for creating an asset."""

    pass


class AssetRead(AssetBase):
    """Schema for reading a network asset."""

    pass


class AssetDetail(AssetRead):
    """Schema for detailed asset telemetry including alert counts and recent alerts."""

    alert_count: int = 0
    recent_alerts: list[AlertRead] = Field(default_factory=list)


class AssetSearch(BaseModel):
    """Query parameters for searching assets."""

    query: str | None = None
    asset_type: str | None = None
    is_malicious: bool | None = None
    limit: int = 50
    offset: int = 0


class AssetSearchResponse(BaseModel):
    """Paginated asset search response."""

    items: list[AssetRead]
    total: int
    limit: int
    offset: int
