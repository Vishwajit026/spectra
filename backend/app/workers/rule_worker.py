from __future__ import annotations

import asyncio
from typing import Protocol

from app.core.database import async_session_factory
from app.core.logging import get_logger
from app.db.repositories.rule_repo import RuleRepository
from app.workers.celery_app import celery_app

logger = get_logger(__name__)


class SensorClient(Protocol):
    """Minimal SSH/config-management interface for sensor rule deployment."""

    def exec_command(self, command: str) -> tuple[int, str, str]:
        """Execute a command on a sensor and return (exit_code, stdout, stderr)."""
        ...


async def _get_rule_text(rule_id: str) -> str | None:
    async with async_session_factory() as session:
        rule = await RuleRepository(session).get(rule_id)
        return rule.rule_text if rule is not None else None


def get_sensor_client(target: str) -> SensorClient:
    """Return a sensor transport client (overridden/mocked in production/tests)."""
    raise RuntimeError(f"No sensor SSH transport configured for target '{target}'")


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="rules",
    name="app.workers.rule_worker.deploy_rule_task",
)  # type: ignore[untyped-decorator]
def deploy_rule_task(self: object, rule_id: str, targets: list[str]) -> dict[str, dict[str, str]]:
    """Idempotently deploy rule text to target sensors and roll back on reload failure."""
    rule_text = asyncio.run(_get_rule_text(rule_id))
    if rule_text is None:
        return {target: {"status": "failed", "error": "Rule not found"} for target in targets}

    results: dict[str, dict[str, str]] = {}
    for target in targets:
        try:
            client = get_sensor_client(target)
            client.exec_command(
                "cp /etc/suricata/rules/local.rules /etc/suricata/rules/local.rules.bak"
            )
            client.exec_command(
                f"grep -qxF {rule_text!r} /etc/suricata/rules/local.rules || "
                f"printf '%s\\n' {rule_text!r} >> /etc/suricata/rules/local.rules"
            )
            exit_code, _, stderr = client.exec_command("suricatactl reload-rules")
            if exit_code != 0:
                client.exec_command(
                    "mv /etc/suricata/rules/local.rules.bak /etc/suricata/rules/local.rules"
                )
                results[target] = {
                    "status": "rolled_back",
                    "error": stderr or "reload-rules failed",
                }
            else:
                results[target] = {"status": "success"}
        except Exception as exc:
            logger.error("rule_deploy_failed", rule_id=rule_id, target=target, error=str(exc))
            results[target] = {"status": "failed", "error": str(exc)}
    return results
