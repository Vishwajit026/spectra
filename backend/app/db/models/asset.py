from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import Base


class Asset(Base):
    """Network asset inventory table (upserted from flow telemetry)."""

    __tablename__ = "assets"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    os: Mapped[str | None] = mapped_column(String(100), nullable=True)
    asset_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    criticality: Mapped[int] = mapped_column(Integer, default=1)
    tags: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)

    # Behavioral baselines
    avg_daily_connections: Mapped[float] = mapped_column(Float, default=0.0)
    avg_daily_bytes: Mapped[float] = mapped_column(Float, default=0.0)
    common_ports: Mapped[list[int]] = mapped_column(ARRAY(Integer), default=list)
    common_protocols: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)

    # Threat intel
    threat_score: Mapped[float] = mapped_column(Float, default=0.0)
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False)
    intel_sources: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
