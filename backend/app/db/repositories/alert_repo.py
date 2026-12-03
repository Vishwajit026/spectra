from datetime import datetime
from typing import cast

from sqlalchemy import CursorResult, func, insert, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.alert import Alert


class AlertRepository:
    """Async repository for Alert hypertable operations."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_batch(self, alerts: list[Alert]) -> int:
        """Batch insert alerts using SQLAlchemy Core insert."""
        if not alerts:
            return 0
        rows: list[dict[str, object]] = [
            {
                "ts": a.ts,
                "flow_id": a.flow_id,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "src_port": a.src_port,
                "dst_port": a.dst_port,
                "proto": a.proto or "",
                "source": a.source,
                "rule_id": a.rule_id,
                "rule_name": a.rule_name,
                "threat_score": a.threat_score,
                "confidence": a.confidence or 0.0,
                "severity": a.severity,
                "mitre_tactic_ids": a.mitre_tactic_ids or [],
                "mitre_technique_ids": a.mitre_technique_ids or [],
                "explanation": a.explanation or {},
                "status": a.status or "new",
                "assignee": a.assignee,
                "notes": a.notes,
            }
            for a in alerts
        ]
        result = cast(CursorResult[object], await self.session.execute(insert(Alert).values(rows)))
        await self.session.commit()
        return int(result.rowcount or len(rows))

    async def search(
        self,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        ts_from: datetime | None = None,
        ts_to: datetime | None = None,
        source: str | None = None,
        severity: str | None = None,
        mitre_technique: str | None = None,
        status: str | None = None,
        min_score: float | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Alert], int]:
        """Search alerts with filters and return (items, total_count)."""
        stmt = select(Alert)
        count_stmt = select(func.count()).select_from(Alert)

        if src_ip is not None:
            stmt = stmt.where(Alert.src_ip == src_ip)
            count_stmt = count_stmt.where(Alert.src_ip == src_ip)
        if dst_ip is not None:
            stmt = stmt.where(Alert.dst_ip == dst_ip)
            count_stmt = count_stmt.where(Alert.dst_ip == dst_ip)
        if ts_from is not None:
            stmt = stmt.where(Alert.ts >= ts_from)
            count_stmt = count_stmt.where(Alert.ts >= ts_from)
        if ts_to is not None:
            stmt = stmt.where(Alert.ts <= ts_to)
            count_stmt = count_stmt.where(Alert.ts <= ts_to)
        if source is not None:
            stmt = stmt.where(Alert.source == source)
            count_stmt = count_stmt.where(Alert.source == source)
        if severity is not None:
            stmt = stmt.where(Alert.severity == severity)
            count_stmt = count_stmt.where(Alert.severity == severity)
        if mitre_technique is not None:
            stmt = stmt.where(Alert.mitre_technique_ids.contains([mitre_technique]))
            count_stmt = count_stmt.where(Alert.mitre_technique_ids.contains([mitre_technique]))
        if status is not None:
            stmt = stmt.where(Alert.status == status)
            count_stmt = count_stmt.where(Alert.status == status)
        if min_score is not None:
            stmt = stmt.where(Alert.threat_score >= min_score)
            count_stmt = count_stmt.where(Alert.threat_score >= min_score)

        total_res = await self.session.execute(count_stmt)
        total = int(total_res.scalar_one())

        items_res = await self.session.execute(
            stmt.order_by(Alert.ts.desc()).limit(limit).offset(offset)
        )
        return list(items_res.scalars().all()), total

    async def get_by_id(self, alert_id: int) -> Alert | None:
        """Fetch a single alert by ID."""
        res = await self.session.execute(select(Alert).where(Alert.id == alert_id))
        return res.scalar_one_or_none()

    async def update_status(
        self,
        alert_id: int,
        status: str,
        assignee: str | None,
        notes: str | None,
    ) -> None:
        """Update alert triage status, assignee, and notes."""
        stmt = (
            update(Alert)
            .where(Alert.id == alert_id)
            .values(status=status, assignee=assignee, notes=notes)
        )
        await self.session.execute(stmt)
        await self.session.commit()

    async def get_timeline_stats(
        self,
        ts_from: datetime,
        ts_to: datetime,
        interval: str = "1 hour",
    ) -> list[dict[str, object]]:
        """Aggregate alert counts by time bucket using TimescaleDB time_bucket."""
        query = text(
            "SELECT time_bucket(:interval, ts) AS bucket, COUNT(*) AS count "
            "FROM alerts WHERE ts >= :ts_from AND ts <= :ts_to "
            "GROUP BY bucket ORDER BY bucket ASC;"
        )
        res = await self.session.execute(
            query,
            {"interval": interval, "ts_from": ts_from, "ts_to": ts_to},
        )
        return [{"bucket": row[0], "count": int(row[1])} for row in res.fetchall()]

    async def count_by_ip(self, ip: str) -> int:
        """Count total alerts involving an IP as source or destination."""
        stmt = (
            select(func.count())
            .select_from(Alert)
            .where(or_(Alert.src_ip == ip, Alert.dst_ip == ip))
        )
        res = await self.session.execute(stmt)
        return int(res.scalar_one())

    async def get_recent_by_ip(self, ip: str, limit: int = 10) -> list[Alert]:
        """Fetch recent alerts involving an IP as source or destination."""
        stmt = (
            select(Alert)
            .where(or_(Alert.src_ip == ip, Alert.dst_ip == ip))
            .order_by(Alert.ts.desc())
            .limit(limit)
        )
        res = await self.session.execute(stmt)
        return list(res.scalars().all())
