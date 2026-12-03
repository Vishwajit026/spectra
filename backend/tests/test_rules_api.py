from collections.abc import AsyncIterator
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.core.config import get_settings
from app.db.models.rule import Rule
from app.main import app


async def test_rules_api_list_create_and_test() -> None:
    settings = get_settings()
    now = datetime.now(UTC)
    sample = Rule(
        id="suricata:1001",
        name="Test Rule",
        source="suricata",
        rule_text="alert tcp any any -> any any (sid:1001;)",
        compiled=True,
        enabled=True,
        severity="high",
        mitre_technique_ids=["T1059"],
        created_at=now,
        updated_at=now,
        created_by="analyst",
    )

    session = AsyncMock()
    list_res = MagicMock()
    list_res.scalars.return_value.all.return_value = [sample]
    create_res = MagicMock()
    create_res.scalar_one.return_value = sample
    session.execute.side_effect = [list_res, create_res]

    async def _override() -> AsyncIterator[AsyncMock]:
        yield session

    app.dependency_overrides[get_db] = _override
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r_list = await client.get("/api/v1/rules")
            assert r_list.status_code == 200
            assert len(r_list.json()) == 1

            r_create = await client.post(
                "/api/v1/rules",
                json={
                    "id": "suricata:1001",
                    "name": "Test Rule",
                    "source": "suricata",
                    "rule_text": "alert tcp any any -> any any (sid:1001;)",
                },
                headers={"X-API-Key": settings.api_key},
            )
            assert r_create.status_code == 201

            r_test = await client.post(
                "/api/v1/rules/test",
                json={"rule_text": "alert tcp any any -> any any (sid:1001;)"},
                headers={"X-API-Key": settings.api_key},
            )
            assert r_test.status_code == 200
            assert r_test.json()["passed"] is True
    finally:
        app.dependency_overrides.clear()
