from collections.abc import AsyncIterator
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.db.models.asset import Asset
from app.main import app


async def _override_db() -> AsyncIterator[AsyncMock]:
    yield AsyncMock()


async def test_assets_api_list_and_detail() -> None:
    now = datetime.now(UTC)
    sample = Asset(
        ip="10.0.0.10",
        first_seen=now,
        last_seen=now,
        hostname="web-01",
        tags=[],
        common_ports=[],
        common_protocols=[],
        intel_sources=[],
        criticality=3,
        threat_score=15.0,
        is_malicious=False,
        avg_daily_connections=12.0,
        avg_daily_bytes=2048.0,
    )

    app.dependency_overrides[get_db] = _override_db
    try:
        transport = ASGITransport(app=app)
        with (
            patch(
                "app.api.v1.assets.AssetRepository.search",
                new_callable=AsyncMock,
                return_value=([sample], 1),
            ),
            patch(
                "app.api.v1.assets.AssetRepository.get_by_ip",
                new_callable=AsyncMock,
                return_value=sample,
            ),
            patch(
                "app.api.v1.assets.AlertRepository.count_by_ip",
                new_callable=AsyncMock,
                return_value=2,
            ),
            patch(
                "app.api.v1.assets.AlertRepository.get_recent_by_ip",
                new_callable=AsyncMock,
                return_value=[],
            ),
        ):
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                res = await client.get("/api/v1/assets")
                assert res.status_code == 200
                assert res.json()["total"] == 1

                detail = await client.get("/api/v1/assets/10.0.0.10")
                assert detail.status_code == 200
                assert detail.json()["alert_count"] == 2
    finally:
        app.dependency_overrides.clear()
