from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

from app.db.models.asset import Asset
from app.db.models.flow import Flow
from app.db.repositories.asset_repo import AssetRepository


async def test_asset_repo_upsert_search_and_intel() -> None:
    session = AsyncMock()
    repo = AssetRepository(session)
    now = datetime.now(UTC)

    asset = Asset(ip="10.0.0.10", first_seen=now, last_seen=now)
    flow = Flow(
        ts=now,
        src_ip="10.0.0.10",
        src_port=51515,
        dst_ip="8.8.8.8",
        dst_port=53,
        proto="udp",
    )

    upsert_res = MagicMock()
    upsert_res.scalar_one.return_value = asset
    session.execute.return_value = upsert_res

    upserted = await repo.upsert_from_flow(flow)
    assert upserted.ip == "10.0.0.10"

    get_res = MagicMock()
    get_res.scalar_one_or_none.return_value = asset
    session.execute.side_effect = [get_res]
    assert await repo.get_by_ip("10.0.0.10") is not None

    count_res = MagicMock()
    count_res.scalar_one.return_value = 1
    items_res = MagicMock()
    items_res.scalars.return_value.all.return_value = [asset]
    session.execute.side_effect = [count_res, items_res]

    items, total = await repo.search(query="10.0", asset_type=None, is_malicious=False)
    assert total == 1
    assert len(items) == 1

    session.execute.side_effect = [MagicMock()]
    await repo.update_intel("10.0.0.10", 92.0, True, ["abuseipdb"])
    await repo.update_baselines()
