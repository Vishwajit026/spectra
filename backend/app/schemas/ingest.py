from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class EVEFlow(BaseModel):
    """Suricata EVE nested flow object."""

    model_config = ConfigDict(extra="allow")

    pkts_toserver: int = 0
    pkts_toclient: int = 0
    bytes_toserver: int = 0
    bytes_toclient: int = 0
    packets: int | None = None
    bytes: int | None = None
    start: datetime | None = None
    end: datetime | None = None


class EVEAlertBlock(BaseModel):
    """Suricata EVE nested alert object."""

    model_config = ConfigDict(extra="allow")

    signature_id: int
    signature: str
    category: str = ""
    severity: int = 3
    metadata: dict[str, list[str]] = Field(default_factory=dict)


class EVEEvent(BaseModel):
    """Suricata EVE JSON event payload."""

    model_config = ConfigDict(extra="allow")

    timestamp: datetime
    event_type: str
    src_ip: str
    dest_ip: str
    src_port: int = 0
    dest_port: int = 0
    proto: str = "TCP"
    flow: EVEFlow | None = None
    alert: EVEAlertBlock | None = None
