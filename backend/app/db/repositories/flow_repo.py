from datetime import datetime
from typing import cast

from sqlalchemy import CursorResult, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.flow import Flow


class FlowRepository:
    """Async repository for Flow hypertable operations."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_batch(self, flows: list[Flow]) -> int:
        """Batch insert flows idempotently via ON CONFLICT DO NOTHING."""
        if not flows:
            return 0
        rows: list[dict[str, object]] = [
            {
                "ts": f.ts,
                "src_ip": f.src_ip,
                "src_port": f.src_port,
                "dst_ip": f.dst_ip,
                "dst_port": f.dst_port,
                "proto": f.proto,
                "packets": f.packets or 0,
                "bytes": f.bytes or 0,
                "duration": f.duration or 0.0,
                "service": f.service,
                "conn_state": f.conn_state,
                "ja3": f.ja3,
                "ja3s": f.ja3s,
                "sni": f.sni,
                "dns_query": f.dns_query,
                "dns_rcode": f.dns_rcode,
                "http_host": f.http_host,
                "http_uri": f.http_uri,
                "http_user_agent": f.http_user_agent,
                "http_status": f.http_status,
                "threat_score": f.threat_score or 0.0,
                "anomaly_score": f.anomaly_score or 0.0,
            }
            for f in flows
        ]
        stmt = (
            pg_insert(Flow)
            .values(rows)
            .on_conflict_do_nothing(
                index_elements=["ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto"]
            )
        )
        result = cast(CursorResult[object], await self.session.execute(stmt))
        await self.session.commit()
        return int(result.rowcount or len(rows))

    async def search(
        self,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        ts_from: datetime | None = None,
        ts_to: datetime | None = None,
        proto: str | None = None,
        min_threat_score: float | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Flow], int]:
        """Search flows with filters and return (items, total_count)."""
        stmt = select(Flow)
        count_stmt = select(func.count()).select_from(Flow)

        if src_ip is not None:
            stmt = stmt.where(Flow.src_ip == src_ip)
            count_stmt = count_stmt.where(Flow.src_ip == src_ip)
        if dst_ip is not None:
            stmt = stmt.where(Flow.dst_ip == dst_ip)
            count_stmt = count_stmt.where(Flow.dst_ip == dst_ip)
        if ts_from is not None:
            stmt = stmt.where(Flow.ts >= ts_from)
            count_stmt = count_stmt.where(Flow.ts >= ts_from)
        if ts_to is not None:
            stmt = stmt.where(Flow.ts <= ts_to)
            count_stmt = count_stmt.where(Flow.ts <= ts_to)
        if proto is not None:
            stmt = stmt.where(Flow.proto == proto)
            count_stmt = count_stmt.where(Flow.proto == proto)
        if min_threat_score is not None:
            stmt = stmt.where(Flow.threat_score >= min_threat_score)
            count_stmt = count_stmt.where(Flow.threat_score >= min_threat_score)

        total_res = await self.session.execute(count_stmt)
        total = int(total_res.scalar_one())

        items_res = await self.session.execute(
            stmt.order_by(Flow.ts.desc()).limit(limit).offset(offset)
        )
        return list(items_res.scalars().all()), total

    async def get_by_id(self, flow_id: int) -> Flow | None:
        """Fetch a single flow by ID."""
        res = await self.session.execute(select(Flow).where(Flow.id == flow_id))
        return res.scalar_one_or_none()

    async def update_threat_score(self, flow_id: int, score: float, anomaly: float) -> None:
        """Update threat and anomaly scores for a flow."""
        stmt = (
            update(Flow)
            .where(Flow.id == flow_id)
            .values(threat_score=score, anomaly_score=anomaly)
        )
        await self.session.execute(stmt)
        await self.session.commit()
