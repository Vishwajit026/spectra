from datetime import datetime

from pydantic import BaseModel, ConfigDict


class FlowBase(BaseModel):
    """Base schema for network flow records."""

    model_config = ConfigDict(from_attributes=True)

    ts: datetime
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: str
    packets: int = 0
    bytes: int = 0
    duration: float = 0.0
    service: str | None = None
    conn_state: str | None = None
    ja3: str | None = None
    ja3s: str | None = None
    sni: str | None = None
    dns_query: str | None = None
    dns_rcode: str | None = None
    http_host: str | None = None
    http_uri: str | None = None
    http_user_agent: str | None = None
    http_status: int | None = None
    threat_score: float = 0.0
    anomaly_score: float = 0.0


class FlowCreate(FlowBase):
    """Schema for creating a network flow record."""

    pass


class FlowRead(FlowBase):
    """Schema for reading a network flow record."""

    id: int


class FlowSearch(BaseModel):
    """Query parameters for searching network flows."""

    src_ip: str | None = None
    dst_ip: str | None = None
    ts_from: datetime | None = None
    ts_to: datetime | None = None
    proto: str | None = None
    min_threat_score: float | None = None
    limit: int = 50
    offset: int = 0


class FlowSearchResponse(BaseModel):
    """Paginated flow search response."""

    items: list[FlowRead]
    total: int
    limit: int
    offset: int
