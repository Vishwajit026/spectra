from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient

from app.main import create_app


async def test_ready_and_exception_handlers() -> None:
    app = create_app()
    with (
        patch("app.main._check_db", AsyncMock(return_value=True)),
        patch("app.main._check_redis", AsyncMock(return_value=True)),
        patch("app.main._check_kafka", AsyncMock(return_value=True)),
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            res_ok = await client.get("/ready")
            assert res_ok.status_code == 200
            assert res_ok.json()["ready"] is True

    with (
        patch("app.main._check_db", AsyncMock(return_value=False)),
        patch("app.main._check_redis", AsyncMock(return_value=True)),
        patch("app.main._check_kafka", AsyncMock(return_value=True)),
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            res_fail = await client.get("/ready")
            assert res_fail.status_code == 503
            assert res_fail.json()["ready"] is False
