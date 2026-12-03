from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import delete, insert, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.rule import Rule
from app.schemas.rule import RuleCreate, RuleUpdate, RuleVersion
from app.services.rule_git import get_rule_git_history


class RuleRepository:
    """Async repository for detection rule CRUD operations."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def list(
        self,
        enabled: bool | None = None,
        source: str | None = None,
        search: str | None = None,
    ) -> list[Rule]:
        """List rules filtered by enabled status, source, or search query."""
        stmt = select(Rule).order_by(Rule.created_at.desc())
        if enabled is not None:
            stmt = stmt.where(Rule.enabled.is_(enabled))
        if source is not None:
            stmt = stmt.where(Rule.source == source)
        if search:
            pattern = f"%{search}%"
            stmt = stmt.where(or_(Rule.name.ilike(pattern), Rule.rule_text.ilike(pattern)))
        res = await self.session.execute(stmt)
        return list(res.scalars().all())

    async def get(self, rule_id: str) -> Rule | None:
        """Fetch a single rule by ID."""
        res = await self.session.execute(select(Rule).where(Rule.id == rule_id))
        return res.scalar_one_or_none()

    async def create(self, payload: RuleCreate, created_by: str | None = None) -> Rule:
        """Create and persist a new detection rule."""
        stmt = (
            insert(Rule)
            .values(
                id=payload.id,
                name=payload.name,
                source=payload.source,
                rule_text=payload.rule_text,
                enabled=payload.enabled,
                severity=payload.severity,
                mitre_technique_ids=payload.mitre_technique_ids,
                description=payload.description,
                created_by=created_by or payload.created_by,
            )
            .returning(Rule)
        )
        res = await self.session.execute(stmt)
        await self.session.commit()
        return res.scalar_one()

    async def update(self, rule_id: str, payload: RuleUpdate) -> Rule | None:
        """Update fields on an existing rule."""
        values = payload.model_dump(exclude_none=True)
        if not values:
            return await self.get(rule_id)
        stmt = update(Rule).where(Rule.id == rule_id).values(**values).returning(Rule)
        res = await self.session.execute(stmt)
        await self.session.commit()
        return res.scalar_one_or_none()

    async def delete(self, rule_id: str) -> bool:
        """Delete a rule by ID."""
        res = await self.session.execute(
            delete(Rule).where(Rule.id == rule_id).returning(Rule.id)
        )
        await self.session.commit()
        return res.scalar_one_or_none() is not None

    async def get_history(self, rule_id: str) -> Sequence[RuleVersion]:
        """Return git commit history for a rule."""
        return await get_rule_git_history(rule_id)
