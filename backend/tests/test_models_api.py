from collections.abc import AsyncIterator
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.core.config import get_settings
from app.db.models.model_metric import ModelMetric
from app.main import app


async def test_models_api_list_performance_and_retrain() -> None:
    settings = get_settings()
    now = datetime.now(UTC)
    metric = ModelMetric(
        id=1,
        ts=now,
        model_name="iforest",
        model_version="1.0.0",
        precision=0.91,
        recall=0.88,
        f1=0.895,
        auc_roc=0.95,
        auc_pr=0.92,
        false_positives_per_day=2.5,
        feature_drift_js=0.05,
        prediction_drift_ks=0.04,
        sample_count=1000,
        missing_feature_rate=0.0,
    )

    session = AsyncMock()
    res_mock = MagicMock()
    res_mock.scalars.return_value.all.return_value = [metric]
    session.execute.return_value = res_mock

    async def _override() -> AsyncIterator[AsyncMock]:
        yield session

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        with patch("app.api.v1.models.kafka_producer.send_batch", new_callable=AsyncMock) as mock_k:
            mock_k.return_value = 1
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                list_res = await client.get("/api/v1/models")
                assert list_res.status_code == 200
                assert list_res.json()[0]["model_name"] == "iforest"

                perf_res = await client.get("/api/v1/models/iforest")
                assert perf_res.status_code == 200
                assert perf_res.json()["f1"] == 0.895

                retrain_res = await client.post(
                    "/api/v1/models/iforest/retrain",
                    headers={"X-API-Key": settings.api_key},
                )
                assert retrain_res.status_code == 202
                assert retrain_res.json() == {"status": "queued", "model": "iforest"}
    finally:
        app.dependency_overrides.clear()
