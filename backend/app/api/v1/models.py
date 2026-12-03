from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.audit import audit_log
from app.core.config import get_settings
from app.core.demo_store import demo_store
from app.core.security import Role, require_role
from app.db.models.model_metric import ModelMetric
from app.schemas.model import ModelPerformance
from app.services.kafka_producer import kafka_producer

models_router = APIRouter()


@models_router.get(
    "",
    response_model=list[ModelPerformance],
    summary="List registered ML models and latest metrics",
)
async def list_models(db: AsyncSession = Depends(get_db)) -> list[ModelPerformance]:
    """Query model_metrics hypertable for latest metrics and F1 history per model."""
    if get_settings().local_demo_mode:
        return demo_store.list_models()
    stmt = select(ModelMetric).order_by(ModelMetric.ts.desc()).limit(500)
    res = await db.execute(stmt)
    rows = list(res.scalars().all())

    by_model: dict[str, list[ModelMetric]] = {}
    for row in rows:
        by_model.setdefault(row.model_name, []).append(row)

    result: list[ModelPerformance] = []
    for name, metrics in by_model.items():
        latest = metrics[0]
        history = [float(m.f1) for m in reversed(metrics[:30]) if m.f1 is not None]
        result.append(
            ModelPerformance(
                model_name=name,
                model_version=latest.model_version,
                precision=latest.precision,
                recall=latest.recall,
                f1=latest.f1,
                auc_roc=latest.auc_roc,
                auc_pr=latest.auc_pr,
                false_positives_per_day=latest.false_positives_per_day,
                feature_drift_js=latest.feature_drift_js,
                prediction_drift_ks=latest.prediction_drift_ks,
                f1_history=history,
            )
        )
    return result


@models_router.get(
    "/{model_name}",
    response_model=ModelPerformance,
    summary="Get performance metrics for a model",
)
async def get_model_performance(
    model_name: str,
    ts_from: datetime | None = Query(None),
    ts_to: datetime | None = Query(None),
    db: AsyncSession = Depends(get_db),
) -> ModelPerformance:
    """Fetch aggregated metrics for a specific model over an optional time range."""
    if get_settings().local_demo_mode:
        demo_m = demo_store.get_model(model_name)
        if demo_m is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Model not found")
        return demo_m
    stmt = select(ModelMetric).where(ModelMetric.model_name == model_name)
    if ts_from is not None:
        stmt = stmt.where(ModelMetric.ts >= ts_from)
    if ts_to is not None:
        stmt = stmt.where(ModelMetric.ts <= ts_to)
    stmt = stmt.order_by(ModelMetric.ts.desc()).limit(100)
    res = await db.execute(stmt)
    metrics = list(res.scalars().all())
    if not metrics:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Model not found")
    latest = metrics[0]
    history = [float(m.f1) for m in reversed(metrics[:30]) if m.f1 is not None]
    return ModelPerformance(
        model_name=latest.model_name,
        model_version=latest.model_version,
        precision=latest.precision,
        recall=latest.recall,
        f1=latest.f1,
        auc_roc=latest.auc_roc,
        auc_pr=latest.auc_pr,
        false_positives_per_day=latest.false_positives_per_day,
        feature_drift_js=latest.feature_drift_js,
        prediction_drift_ks=latest.prediction_drift_ks,
        f1_history=history,
    )


@models_router.post(
    "/{model_name}/retrain",
    status_code=202,
    summary="Trigger asynchronous model retraining",
)
async def trigger_retrain(
    model_name: str,
    user_id: str = Depends(require_role(Role.ADMIN)),
) -> dict[str, str]:
    """Publish a retrain event to the 'model.retrain' Kafka topic."""
    await kafka_producer.send_batch(
        "model.retrain", [{"model": model_name, "triggered_by": user_id}]
    )
    await audit_log("retrain", "model", model_name, user_id)
    return {"status": "queued", "model": model_name}
