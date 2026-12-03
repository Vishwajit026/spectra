from collections.abc import AsyncIterator
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.core.config import get_settings
from app.db.models.alert import Alert
from app.main import app


async def _override_db() -> AsyncIterator[AsyncMock]:
    yield AsyncMock()


async def test_alerts_api_endpoints() -> None:
    settings = get_settings()
    now = datetime.now(UTC)
    sample = Alert(
        id=1,
        ts=now,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        proto="tcp",
        source="suricata",
        threat_score=80.0,
        confidence=0.9,
        severity="high",
        mitre_tactic_ids=[],
        mitre_technique_ids=[],
        explanation={},
        status="new",
    )

    app.dependency_overrides[get_db] = _override_db
    try:
        transport = ASGITransport(app=app)
        with (
            patch(
                "app.api.v1.alerts.AlertRepository.search",
                new_callable=AsyncMock,
                return_value=([sample], 1),
            ),
            patch(
                "app.api.v1.alerts.AlertRepository.get_by_id",
                new_callable=AsyncMock,
                return_value=sample,
            ),
            patch(
                "app.api.v1.alerts.AlertRepository.update_status",
                new_callable=AsyncMock,
                return_value=None,
            ),
            patch(
                "app.api.v1.alerts.AlertRepository.get_timeline_stats",
                new_callable=AsyncMock,
                return_value=[{"bucket": now.isoformat(), "count": 1}],
            ),
        ):
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                list_res = await client.get("/api/v1/alerts")
                assert list_res.status_code == 200
                assert list_res.json()["total"] == 1

                get_res = await client.get("/api/v1/alerts/1")
                assert get_res.status_code == 200
                assert get_res.json()["id"] == 1

                patch_res = await client.patch(
                    "/api/v1/alerts/1/status",
                    json={"status": "ack", "assignee": "analyst"},
                    headers={"X-API-Key": settings.api_key},
                )
                assert patch_res.status_code == 200

                tl_res = await client.get(
                    "/api/v1/alerts/stats/timeline",
                    params={"ts_from": now.isoformat(), "ts_to": now.isoformat(), "interval": "1h"},
                )
                assert tl_res.status_code == 200
                assert len(tl_res.json()) == 1
    finally:
        app.dependency_overrides.clear()
