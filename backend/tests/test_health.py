from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient

from app.main import app


async def test_health_and_ready_endpoints() -> None:
    transport = ASGITransport(app=app)
    with (
        patch("app.main._check_db", new_callable=AsyncMock, return_value=True),
        patch("app.main._check_redis", new_callable=AsyncMock, return_value=True),
        patch("app.main._check_kafka", new_callable=AsyncMock, return_value=True),
    ):
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            health_res = await client.get("/health")
            assert health_res.status_code == 200
            body = health_res.json()
            assert body["status"] == "ok"
            assert body["checks"] == {"db": True, "redis": True, "kafka": True}
            assert "X-Request-ID" in health_res.headers

            ready_res = await client.get("/ready")
            assert ready_res.status_code == 200
            assert ready_res.json()["ready"] is True

    with (
        patch("app.main._check_db", new_callable=AsyncMock, return_value=False),
        patch("app.main._check_redis", new_callable=AsyncMock, return_value=True),
        patch("app.main._check_kafka", new_callable=AsyncMock, return_value=True),
    ):
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            ready_down = await client.get("/ready")
            assert ready_down.status_code == 503
            assert ready_down.json()["ready"] is False


async def test_v1_health_and_openapi_docs() -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        v1_res = await client.get("/api/v1/health")
        assert v1_res.status_code == 200
        assert v1_res.json() == {"status": "ok", "version": "v1"}

        docs_res = await client.get("/docs")
        assert docs_res.status_code == 200
