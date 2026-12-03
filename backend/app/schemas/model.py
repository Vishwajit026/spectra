from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ModelBase(BaseModel):
    """Base schema for ML threat detection models."""

    model_config = ConfigDict(from_attributes=True)

    ts: datetime
    model_name: str
    model_version: str


class ModelCreate(ModelBase):
    """Schema for registering a model metric snapshot."""

    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    auc_roc: float | None = None
    auc_pr: float | None = None
    false_positives_per_day: float | None = None
    feature_drift_js: float | None = None
    prediction_drift_ks: float | None = None
    sample_count: int = 0
    missing_feature_rate: float = 0.0


class ModelRead(ModelBase):
    """Schema for reading ML model metadata."""

    id: int


class ModelPerformance(BaseModel):
    """Schema for ML model evaluation and drift metrics."""

    model_config = ConfigDict(from_attributes=True)

    model_name: str
    model_version: str
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    auc_roc: float | None = None
    auc_pr: float | None = None
    false_positives_per_day: float | None = None
    feature_drift_js: float | None = None
    prediction_drift_ks: float | None = None
    f1_history: list[float] = Field(default_factory=list)


class ModelDrift(BaseModel):
    """Schema for ML model drift indicators."""

    model_config = ConfigDict(from_attributes=True)

    model_name: str
    model_version: str
    feature_drift_js: float | None = None
    prediction_drift_ks: float | None = None
    sample_count: int = 0
    missing_feature_rate: float = 0.0
