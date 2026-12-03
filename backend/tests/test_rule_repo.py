from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from app.db.repositories.rule_repo import RuleRepository
from app.schemas.rule import RuleCreate, RuleUpdate


async def test_rule_repository_crud_and_history() -> None:
    session = AsyncMock()
    rule_text = "alert tcp any any -> any any (sid:1;)"
    sample = SimpleNamespace(id="r-1", name="Rule 1", rule_text=rule_text)

    list_res = MagicMock()
    list_res.scalars.return_value.all.return_value = [sample]
    get_res = MagicMock()
    get_res.scalar_one_or_none.return_value = sample
    create_res = MagicMock()
    create_res.scalar_one.return_value = sample
    update_res = MagicMock()
    update_res.scalar_one_or_none.return_value = sample
    del_res = MagicMock()
    del_res.scalar_one_or_none.return_value = "r-1"

    session.execute.side_effect = [list_res, get_res, create_res, update_res, del_res]

    repo = RuleRepository(session)
    items = await repo.list(enabled=True, source="suricata", search="Rule")
    assert len(items) == 1
    assert await repo.get("r-1") is sample
    created = await repo.create(
        RuleCreate(id="r-1", name="Rule 1", source="suricata", rule_text=rule_text),
        created_by="api",
    )
    assert created is sample
    updated = await repo.update("r-1", RuleUpdate(name="Updated"))
    assert updated is sample
    assert await repo.delete("r-1") is True

    with patch("app.db.repositories.rule_repo.get_rule_git_history", AsyncMock(return_value=[])):
        assert await repo.get_history("r-1") == []
