from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Float, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import Base


class Alert(Base):
    """Threat alert hypertable partitioned by timestamp."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_ts_score", "ts", "threat_score"),
        Index("ix_alerts_src_dst", "src_ip", "dst_ip"),
        Index("ix_alerts_mitre", "mitre_technique_ids", postgresql_using="gin"),
        {
            "timescaledb_hypertable": {
                "time_column": "ts",
                "chunk_time_interval": "1 day",
                "compress_after": "30 days",
            }
        },
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True, nullable=False)
    flow_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    proto: Mapped[str] = mapped_column(String(10), default="")

    # Detection source
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    rule_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Scoring
    threat_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)

    # MITRE
    mitre_tactic_ids: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    mitre_technique_ids: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)

    # Explanation (JSON)
    explanation: Mapped[dict[str, object]] = mapped_column(JSONB, default=dict)

    # Status
    status: Mapped[str] = mapped_column(String(20), default="new")
    assignee: Mapped[str | None] = mapped_column(String(100), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
