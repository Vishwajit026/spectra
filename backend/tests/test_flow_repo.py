from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

from app.db.models.flow import Flow
from app.db.repositories.flow_repo import FlowRepository


def _make_session() -> AsyncMock:
    session = AsyncMock()
    return session


async def test_flow_repo_create_batch_and_empty() -> None:
    session = _make_session()
    repo = FlowRepository(session)
    assert await repo.create_batch([]) == 0

    exec_result = MagicMock()
    exec_result.rowcount = 1
    session.execute.return_value = exec_result

    now = datetime.now(UTC)
    flow = Flow(
        ts=now,
        src_ip="10.0.0.1",
        src_port=1234,
        dst_ip="10.0.0.2",
        dst_port=443,
        proto="tcp",
        packets=10,
        bytes=1200,
    )
    inserted = await repo.create_batch([flow])
    assert inserted == 1
    session.execute.assert_awaited_once()
    session.commit.assert_awaited_once()


async def test_flow_repo_search_get_and_update() -> None:
    session = _make_session()
    repo = FlowRepository(session)

    now = datetime.now(UTC)
    sample = Flow(
        id=42,
        ts=now,
        src_ip="10.0.0.1",
        src_port=1234,
        dst_ip="10.0.0.2",
        dst_port=443,
        proto="tcp",
    )

    count_res = MagicMock()
    count_res.scalar_one.return_value = 1
    items_res = MagicMock()
    items_res.scalars.return_value.all.return_value = [sample]
    session.execute.side_effect = [count_res, items_res]

    items, total = await repo.search(
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        ts_from=now,
        ts_to=now,
        proto="tcp",
        min_threat_score=0.0,
        limit=10,
        offset=0,
    )
    assert total == 1
    assert len(items) == 1
    assert items[0].id == 42

    get_res = MagicMock()
    get_res.scalar_one_or_none.return_value = sample
    session.execute.side_effect = [get_res]
    found = await repo.get_by_id(42)
    assert found is not None and found.id == 42

    session.execute.side_effect = [MagicMock()]
    await repo.update_threat_score(42, 75.5, 0.85)
    session.commit.assert_awaited()
