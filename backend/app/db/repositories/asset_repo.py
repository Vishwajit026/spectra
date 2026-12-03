from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.asset import Asset
from app.db.models.flow import Flow


class AssetRepository:
    """Async repository for network Asset operations."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def upsert_from_flow(self, flow: Flow) -> Asset:
        """Upsert source asset record from observed network flow."""
        stmt = (
            pg_insert(Asset)
            .values(
                ip=flow.src_ip,
                first_seen=flow.ts,
                last_seen=flow.ts,
                tags=[],
                common_ports=[],
                common_protocols=[],
                intel_sources=[],
            )
            .on_conflict_do_update(
                index_elements=["ip"],
                set_={"last_seen": flow.ts},
            )
            .returning(Asset)
        )
        res = await self.session.execute(stmt)
        await self.session.commit()
        return res.scalar_one()

    async def get_by_ip(self, ip: str) -> Asset | None:
        """Fetch an asset by IP address."""
        res = await self.session.execute(select(Asset).where(Asset.ip == ip))
        return res.scalar_one_or_none()

    async def search(
        self,
        *,
        query: str | None = None,
        asset_type: str | None = None,
        is_malicious: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Asset], int]:
        """Search assets with optional text, type, and threat filters."""
        stmt = select(Asset)
        count_stmt = select(func.count()).select_from(Asset)

        if query is not None:
            pattern = f"%{query}%"
            cond = or_(Asset.ip.ilike(pattern), Asset.hostname.ilike(pattern))
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)
        if asset_type is not None:
            stmt = stmt.where(Asset.asset_type == asset_type)
            count_stmt = count_stmt.where(Asset.asset_type == asset_type)
        if is_malicious is not None:
            stmt = stmt.where(Asset.is_malicious == is_malicious)
            count_stmt = count_stmt.where(Asset.is_malicious == is_malicious)

        total_res = await self.session.execute(count_stmt)
        total = int(total_res.scalar_one())

        items_res = await self.session.execute(
            stmt.order_by(Asset.last_seen.desc()).limit(limit).offset(offset)
        )
        return list(items_res.scalars().all()), total

    async def update_intel(
        self,
        ip: str,
        score: float,
        is_malicious: bool,
        sources: list[str],
    ) -> None:
        """Update threat intelligence fields for an asset."""
        stmt = (
            update(Asset)
            .where(Asset.ip == ip)
            .values(
                threat_score=score,
                is_malicious=is_malicious,
                intel_sources=sources,
            )
        )
        await self.session.execute(stmt)
        await self.session.commit()

    async def update_baselines(self) -> None:
        """Placeholder scheduled job for behavioral baseline updates in later phases."""
        return None
