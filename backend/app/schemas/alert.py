from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AlertExplanation(BaseModel):
    """Structured explanation payload for an alert."""

    model_config = ConfigDict(extra="allow")

    summary: str | None = None
    details: dict[str, object] = Field(default_factory=dict)


class AlertBase(BaseModel):
    """Base schema for threat alerts."""

    model_config = ConfigDict(from_attributes=True)

    ts: datetime
    flow_id: int | None = None
    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    proto: str = ""
    source: str
    rule_id: str | None = None
    rule_name: str | None = None
    threat_score: float
    confidence: float = 0.0
    severity: str
    mitre_tactic_ids: list[str] = Field(default_factory=list)
    mitre_technique_ids: list[str] = Field(default_factory=list)
    explanation: dict[str, object] = Field(default_factory=dict)
    status: str = "new"
    assignee: str | None = None
    notes: str | None = None


class AlertCreate(AlertBase):
    """Schema for creating a threat alert."""

    pass


class AlertRead(AlertBase):
    """Schema for reading a threat alert."""

    id: int


class AlertStatusUpdate(BaseModel):
    """Schema for updating an alert's triage status."""

    status: str
    assignee: str | None = None
    notes: str | None = None


class AlertSearch(BaseModel):
    """Query parameters for searching alerts."""

    src_ip: str | None = None
    dst_ip: str | None = None
    ts_from: datetime | None = None
    ts_to: datetime | None = None
    source: str | None = None
    severity: str | None = None
    mitre_technique: str | None = None
    status: str | None = None
    min_score: float | None = None
    limit: int = 50
    offset: int = 0


class AlertSearchResponse(BaseModel):
    """Paginated alert search response."""

    items: list[AlertRead]
    total: int
    limit: int
    offset: int
