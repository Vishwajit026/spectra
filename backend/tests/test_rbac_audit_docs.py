from unittest.mock import AsyncMock, MagicMock, patch

from httpx import ASGITransport, AsyncClient

from app.core.audit import audit_log
from app.core.config import get_settings
from app.main import create_app


async def test_scalar_docs_and_openapi() -> None:
    app = create_app()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        docs_res = await client.get("/docs")
        assert docs_res.status_code == 200
        assert "scalar" in docs_res.text.lower()

        openapi_res = await client.get("/openapi.json")
        assert openapi_res.status_code == 200
        assert openapi_res.json()["info"]["title"] == get_settings().app_name


async def test_rbac_viewer_forbidden_on_mutating_endpoints() -> None:
    app = create_app()
    settings = get_settings()
    viewer_key = f"viewer:alice:{settings.api_key}"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res_rule = await client.post(
            "/api/v1/rules",
            headers={"X-API-Key": viewer_key},
            json={
                "id": "r-rbac",
                "name": "RBAC Rule",
                "source": "suricata",
                "rule_text": "alert tcp any any -> any any (sid:1001;)",
            },
        )
        assert res_rule.status_code == 403

        res_retrain = await client.post(
            "/api/v1/models/supervised/retrain",
            headers={"X-API-Key": viewer_key},
        )
        assert res_retrain.status_code == 403


async def test_audit_log_writes_to_redis_stream() -> None:
    mock_redis = MagicMock()
    mock_redis.xadd = AsyncMock(return_value="1700000000-0")
    mock_redis.aclose = AsyncMock()

    stream_id = await audit_log(
        action="create",
        resource="rule",
        resource_id="rule-1",
        user_id="api-admin",
        details={"name": "Test"},
        redis_client=mock_redis,
    )
    assert stream_id == "1700000000-0"
    mock_redis.xadd.assert_awaited_once()


def test_demo_data_deterministic() -> None:
    with patch("scripts.demo_data.kafka_producer", MagicMock()):
        from scripts.demo_data import generate_demo_alerts, load_cic_ids_sample

        flows_a = load_cic_ids_sample(100)
        flows_b = load_cic_ids_sample(100)
        assert flows_a == flows_b
        alerts = generate_demo_alerts(flows_a, 10)
        assert len(alerts) == 10
        assert alerts[0]["source"] == "fusion"
