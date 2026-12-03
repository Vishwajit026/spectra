from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Float, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import Base


class ModelMetric(Base):
    """ML model performance and drift metrics hypertable."""

    __tablename__ = "model_metrics"
    __table_args__ = (
        Index("ix_model_metrics_model_ts", "model_name", "ts"),
        {
            "timescaledb_hypertable": {
                "time_column": "ts",
                "chunk_time_interval": "1 day",
            }
        },
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True, nullable=False)
    model_name: Mapped[str] = mapped_column(String(100), nullable=False)
    model_version: Mapped[str] = mapped_column(String(50), nullable=False)

    # Metrics
    precision: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1: Mapped[float | None] = mapped_column(Float, nullable=True)
    auc_roc: Mapped[float | None] = mapped_column(Float, nullable=True)
    auc_pr: Mapped[float | None] = mapped_column(Float, nullable=True)
    false_positives_per_day: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Drift
    feature_drift_js: Mapped[float | None] = mapped_column(Float, nullable=True)
    prediction_drift_ks: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Data quality
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    missing_feature_rate: Mapped[float] = mapped_column(Float, default=0.0)
