from collections.abc import AsyncIterator
from unittest.mock import AsyncMock, MagicMock

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.main import app


async def test_mitre_api_coverage_and_techniques() -> None:
    session = AsyncMock()
    alert_res = MagicMock()
    alert_res.fetchall.return_value = [(["T1059"], "suricata"), (["T1059"], "supervised")]
    rule_res = MagicMock()
    rule_res.fetchall.return_value = [(["T1059"],)]
    session.execute.side_effect = [alert_res, rule_res]

    async def _override() -> AsyncIterator[AsyncMock]:
        yield session

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            cov_res = await client.get("/api/v1/mitre/coverage")
            assert cov_res.status_code == 200
            body = cov_res.json()
            assert len(body["tactics"]) == 14
            t1059 = next(c for c in body["cells"] if c["technique_id"] == "T1059")
            assert t1059["coverage"] == 1.0

            tech_res = await client.get("/api/v1/mitre/techniques")
            assert tech_res.status_code == 200
            assert len(tech_res.json()) == 14
    finally:
        app.dependency_overrides.clear()
