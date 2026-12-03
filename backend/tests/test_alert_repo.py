from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

from app.db.models.alert import Alert
from app.db.repositories.alert_repo import AlertRepository


async def test_alert_repo_create_batch_and_search() -> None:
    session = AsyncMock()
    repo = AlertRepository(session)
    assert await repo.create_batch([]) == 0

    now = datetime.now(UTC)
    alert = Alert(
        id=7,
        ts=now,
        src_ip="10.0.0.5",
        dst_ip="192.168.1.10",
        proto="tcp",
        source="suricata",
        threat_score=80.0,
        severity="high",
    )

    insert_res = MagicMock()
    insert_res.rowcount = 1
    session.execute.return_value = insert_res
    assert await repo.create_batch([alert]) == 1

    count_res = MagicMock()
    count_res.scalar_one.return_value = 1
    items_res = MagicMock()
    items_res.scalars.return_value.all.return_value = [alert]
    session.execute.side_effect = [count_res, items_res]

    items, total = await repo.search(
        src_ip="10.0.0.5",
        dst_ip="192.168.1.10",
        ts_from=now,
        ts_to=now,
        source="suricata",
        severity="high",
        mitre_technique="T1059",
        status="new",
        min_score=50.0,
        limit=20,
        offset=0,
    )
    assert total == 1
    assert items[0].id == 7


async def test_alert_repo_status_and_timeline() -> None:
    session = AsyncMock()
    repo = AlertRepository(session)
    now = datetime.now(UTC)

    get_res = MagicMock()
    get_res.scalar_one_or_none.return_value = None
    session.execute.side_effect = [get_res]
    assert await repo.get_by_id(999) is None

    session.execute.side_effect = [MagicMock()]
    await repo.update_status(7, "ack", "analyst", "Investigating")
    session.commit.assert_awaited()

    tl_res = MagicMock()
    tl_res.fetchall.return_value = [(now, 3)]
    session.execute.side_effect = [tl_res]
    stats = await repo.get_timeline_stats(now, now, "1 hour")
    assert stats == [{"bucket": now, "count": 3}]
