from collections.abc import AsyncIterator
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.db.models.flow import Flow
from app.main import app


async def _override_db() -> AsyncIterator[AsyncMock]:
    yield AsyncMock()


async def test_flows_api_list_and_get() -> None:
    now = datetime.now(UTC)
    sample = Flow(
        id=1,
        ts=now,
        src_ip="10.0.0.1",
        src_port=1234,
        dst_ip="10.0.0.2",
        dst_port=443,
        proto="tcp",
        packets=10,
        bytes=1024,
        duration=1.2,
        threat_score=10.0,
        anomaly_score=0.1,
    )

    app.dependency_overrides[get_db] = _override_db
    try:
        transport = ASGITransport(app=app)
        with (
            patch(
                "app.api.v1.flows.FlowRepository.search",
                new_callable=AsyncMock,
                return_value=([sample], 1),
            ),
            patch(
                "app.api.v1.flows.FlowRepository.get_by_id",
                new_callable=AsyncMock,
                return_value=sample,
            ),
        ):
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                res = await client.get("/api/v1/flows", params={"proto": "tcp"})
                assert res.status_code == 200
                assert res.json()["total"] == 1

                one = await client.get("/api/v1/flows/1")
                assert one.status_code == 200
                assert one.json()["id"] == 1
    finally:
        app.dependency_overrides.clear()
