from collections.abc import AsyncIterator
from unittest.mock import AsyncMock, MagicMock, patch

from httpx import ASGITransport, AsyncClient

from app.core.config import get_settings
from app.main import app


class _FakePubSub:
    def __init__(self) -> None:
        self.subscribed: tuple[str, ...] = ()

    async def subscribe(self, *channels: str) -> None:
        self.subscribed = channels

    async def unsubscribe(self, *channels: str) -> None:
        _ = channels

    async def listen(self) -> AsyncIterator[dict[str, object]]:
        yield {"type": "message", "channel": b"alerts:new", "data": b'{"id": 1}'}
        yield {"type": "message", "channel": b"assets:updated", "data": b'{"ip": "10.0.0.1"}'}
        yield {
            "type": "message",
            "channel": b"models:metrics",
            "data": b'{"model_name": "iforest"}',
        }


async def test_sse_stream_multiplexed_events() -> None:
    settings = get_settings()
    fake_pubsub = _FakePubSub()
    fake_redis = MagicMock()
    fake_redis.pubsub.return_value = fake_pubsub
    fake_redis.aclose = AsyncMock()

    with patch("app.api.v1.alerts.Redis.from_url", return_value=fake_redis):
        transport = ASGITransport(app=app)
        async with (
            AsyncClient(transport=transport, base_url="http://test") as client,
            client.stream(
                "GET",
                "/api/v1/alerts/stream",
                headers={"X-API-Key": settings.api_key},
            ) as res,
        ):
                assert res.status_code == 200
                assert res.headers["x-accel-buffering"] == "no"
                body = (await res.aread()).decode("utf-8")
                assert "event: connected" in body
                assert "event: alert" in body
                assert "event: asset_update" in body
                assert "event: model_metric" in body


async def test_sse_stream_query_param_auth_and_missing_key() -> None:
    settings = get_settings()
    fake_pubsub = _FakePubSub()
    fake_redis = MagicMock()
    fake_redis.pubsub.return_value = fake_pubsub
    fake_redis.aclose = AsyncMock()

    with patch("app.api.v1.alerts.Redis.from_url", return_value=fake_redis):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            unauth = await client.get("/api/v1/alerts/stream")
            assert unauth.status_code == 401

            async with client.stream(
                "GET",
                f"/api/v1/alerts/stream?api_key={settings.api_key}",
            ) as res:
                assert res.status_code == 200
                body = (await res.aread()).decode("utf-8")
                assert "event: connected" in body
