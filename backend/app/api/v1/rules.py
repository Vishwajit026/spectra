from uuid import uuid4

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.audit import audit_log
from app.core.config import get_settings
from app.core.demo_store import demo_store
from app.core.security import Role, get_api_key, require_role
from app.db.repositories.rule_repo import RuleRepository
from app.schemas.rule import (
    RuleCreate,
    RuleDeployResult,
    RuleRead,
    RuleTestRequest,
    RuleTestResult,
    RuleUpdate,
    RuleVersion,
)
from app.services.rule_git import git_commit_deletion, git_commit_rule, run_suricata_test
from app.workers.rule_worker import deploy_rule_task

rules_router = APIRouter()


@rules_router.get("", response_model=list[RuleRead], summary="List detection rules")
async def list_rules(
    db: AsyncSession = Depends(get_db),
    enabled: bool | None = Query(None),
    source: str | None = Query(None),
    search: str | None = Query(None),
) -> list[RuleRead]:
    """Return configured detection rules with optional filters."""
    if get_settings().local_demo_mode:
        return demo_store.list_rules()
    rules = await RuleRepository(db).list(enabled=enabled, source=source, search=search)
    return [RuleRead.model_validate(item) for item in rules]


@rules_router.post("", response_model=RuleRead, status_code=201, summary="Create detection rule")
async def create_rule(
    payload: RuleCreate,
    db: AsyncSession = Depends(get_db),
    user_id: str = Depends(require_role(Role.ADMIN)),
) -> RuleRead:
    """Create a new Suricata or custom detection rule and commit to git."""
    if get_settings().local_demo_mode:
        created_demo = demo_store.create_rule(payload)
        await git_commit_rule(created_demo, "create")
        return created_demo
    rule = await RuleRepository(db).create(payload, created_by=payload.created_by)
    await git_commit_rule(rule, "create")
    await audit_log("create", "rule", rule.id, user_id, {"name": rule.name})
    return RuleRead.model_validate(rule)


@rules_router.post("/test", response_model=RuleTestResult, summary="Test detection rule syntax")
async def test_rule(
    payload: RuleTestRequest,
    _api_key: str = Depends(get_api_key),
) -> RuleTestResult:
    """Validate Suricata rule syntax and run against an optional PCAP sample."""
    return await run_suricata_test(payload.rule_text, payload.pcap_base64)


@rules_router.get("/{rule_id}", response_model=RuleRead, summary="Get detection rule")
async def get_rule(rule_id: str, db: AsyncSession = Depends(get_db)) -> RuleRead:
    """Fetch a single detection rule by ID."""
    if get_settings().local_demo_mode:
        demo_rule = demo_store.get_rule(rule_id)
        if demo_rule is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        return demo_rule
    rule = await RuleRepository(db).get(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return RuleRead.model_validate(rule)


@rules_router.patch("/{rule_id}", response_model=RuleRead, summary="Update detection rule")
async def update_rule(
    rule_id: str,
    payload: RuleUpdate,
    db: AsyncSession = Depends(get_db),
    user_id: str = Depends(require_role(Role.ADMIN)),
) -> RuleRead:
    """Update an existing detection rule and commit the revision to git."""
    if get_settings().local_demo_mode:
        updated_demo = demo_store.update_rule(rule_id, payload)
        if updated_demo is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        await git_commit_rule(updated_demo, "update")
        return updated_demo
    rule = await RuleRepository(db).update(rule_id, payload)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    await git_commit_rule(rule, "update")
    await audit_log("update", "rule", rule_id, user_id)
    return RuleRead.model_validate(rule)


@rules_router.delete("/{rule_id}", status_code=204, summary="Delete detection rule")
async def delete_rule(
    rule_id: str,
    db: AsyncSession = Depends(get_db),
    user_id: str = Depends(require_role(Role.ADMIN)),
) -> None:
    """Delete a detection rule and record deletion in git."""
    deleted = await RuleRepository(db).delete(rule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Rule not found")
    await git_commit_deletion(rule_id)
    await audit_log("delete", "rule", rule_id, user_id)


@rules_router.post("/{rule_id}/deploy", response_model=RuleDeployResult, summary="Deploy rule")
async def deploy_rule(
    rule_id: str,
    targets: list[str] = Body(default=["all"]),
    db: AsyncSession = Depends(get_db),
    user_id: str = Depends(require_role(Role.ADMIN)),
) -> RuleDeployResult:
    """Queue deployment of a rule to the target sensor fleet."""
    if get_settings().local_demo_mode:
        if demo_store.get_rule(rule_id) is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        return RuleDeployResult(job_id=str(uuid4()), status="queued", targets=targets)
    rule = await RuleRepository(db).get(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    job_id = str(uuid4())
    deploy_rule_task.delay(rule_id, targets)
    await audit_log("deploy", "rule", rule_id, user_id, {"targets": targets, "job_id": job_id})
    return RuleDeployResult(job_id=job_id, status="queued", targets=targets)


@rules_router.get(
    "/{rule_id}/history",
    response_model=list[RuleVersion],
    summary="Get rule git history",
)
async def rule_history(rule_id: str, db: AsyncSession = Depends(get_db)) -> list[RuleVersion]:
    """Return git commit history for a detection rule."""
    return list(await RuleRepository(db).get_history(rule_id))
