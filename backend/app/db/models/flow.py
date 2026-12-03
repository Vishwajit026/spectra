from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Float, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import Base


class Flow(Base):
    """Network flow hypertable partitioned by timestamp."""

    __tablename__ = "flows"
    __table_args__ = (
        Index("ix_flows_ts_src_dst", "ts", "src_ip", "dst_ip"),
        Index("ix_flows_ts_proto", "ts", "proto"),
        UniqueConstraint(
            "ts",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "proto",
            name="uq_flows_tuple",
        ),
        {
            "timescaledb_hypertable": {
                "time_column": "ts",
                "chunk_time_interval": "1 day",
                "compress_after": "7 days",
                "compress_segmentby": "src_ip,dst_ip",
            }
        },
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True, nullable=False)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=False)
    proto: Mapped[str] = mapped_column(String(10), nullable=False)
    packets: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    duration: Mapped[float] = mapped_column(Float, default=0.0)

    # Zeek enrichments (nullable)
    service: Mapped[str | None] = mapped_column(String(50), nullable=True)
    conn_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    ja3: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ja3s: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sni: Mapped[str | None] = mapped_column(String(255), nullable=True)
    dns_query: Mapped[str | None] = mapped_column(String(255), nullable=True)
    dns_rcode: Mapped[str | None] = mapped_column(String(20), nullable=True)
    http_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    http_uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    http_user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # ML features (computed in later phases)
    threat_score: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
