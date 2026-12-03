from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.main import create_app
from app.services.rule_git import get_rule_git_history, git_commit_rule, validate_suricata_rule
from app.workers.rule_worker import deploy_rule_task


def test_validate_suricata_rule() -> None:
    valid = 'alert tcp any any -> any any (msg:"Test"; sid:1000001; rev:1;)'
    assert validate_suricata_rule(valid) == []
    assert validate_suricata_rule("") == ["Rule text cannot be empty"]
    assert len(validate_suricata_rule("invalid rule")) > 0


async def test_git_commit_and_history(tmp_path: Path) -> None:
    rule = SimpleNamespace(
        id="rule-git-1",
        rule_text='alert tcp any any -> any any (msg:"Test"; sid:1000001; rev:1;)',
    )
    commit_hash = await git_commit_rule(rule, "create", repo_dir=tmp_path)
    assert len(commit_hash) >= 7
    history = await get_rule_git_history("rule-git-1", repo_dir=tmp_path)
    assert len(history) == 1
    assert history[0].message == "create: rule-git-1"


async def test_rules_crud_and_deploy_endpoints() -> None:
    app = create_app()
    fake_db = MagicMock()
    app.dependency_overrides[get_db] = lambda: fake_db

    fake_rule = SimpleNamespace(
        id="r-1",
        name="Test Rule",
        source="suricata",
        rule_text='alert tcp any any -> any any (msg:"Test"; sid:1000001; rev:1;)',
        compiled=True,
        enabled=True,
        severity="medium",
        mitre_technique_ids=["T1071.001"],
        description=None,
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
        created_by="api",
        last_tested_at=None,
        last_test_passed=None,
    )

    mock_repo = MagicMock()
    mock_repo.list = AsyncMock(return_value=[fake_rule])
    mock_repo.get = AsyncMock(return_value=fake_rule)
    mock_repo.create = AsyncMock(return_value=fake_rule)
    mock_repo.update = AsyncMock(return_value=fake_rule)
    mock_repo.delete = AsyncMock(return_value=True)
    mock_repo.get_history = AsyncMock(return_value=[])

    with (
        patch("app.api.v1.rules.RuleRepository", return_value=mock_repo),
        patch("app.api.v1.rules.git_commit_rule", AsyncMock(return_value="abc123")),
        patch("app.api.v1.rules.git_commit_deletion", AsyncMock(return_value="def456")),
        patch("app.api.v1.rules.deploy_rule_task") as mock_deploy,
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            headers = {"X-API-Key": "test"}
            res_list = await client.get("/api/v1/rules")
            assert res_list.status_code == 200
            assert len(res_list.json()) == 1

            res_test = await client.post(
                "/api/v1/rules/test",
                headers=headers,
                json={"rule_text": fake_rule.rule_text},
            )
            assert res_test.status_code == 200
            assert res_test.json()["passed"] is True

            res_deploy = await client.post(
                "/api/v1/rules/r-1/deploy",
                headers=headers,
                json=["sensor-1"],
            )
            assert res_deploy.status_code == 200
            assert res_deploy.json()["status"] == "queued"
            mock_deploy.delay.assert_called_once_with("r-1", ["sensor-1"])


def test_deploy_rule_task_rolls_back_on_reload_failure() -> None:
    mock_client = MagicMock()
    mock_client.exec_command.side_effect = [
        (0, "", ""),  # backup
        (0, "", ""),  # append
        (1, "", "syntax error"),  # reload-rules failed
        (0, "", ""),  # rollback mv
    ]

    with (
        patch("app.workers.rule_worker._get_rule_text", AsyncMock(return_value="alert tcp ...")),
        patch("app.workers.rule_worker.get_sensor_client", return_value=mock_client),
    ):
        results = deploy_rule_task("r-1", ["sensor-1"])

    assert results["sensor-1"]["status"] == "rolled_back"
