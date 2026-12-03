import asyncio
from datetime import UTC, datetime

from app.core.database import async_session_factory
from app.db.models.flow import Flow
from app.db.repositories.flow_repo import FlowRepository
from app.services.kafka_producer import kafka_producer
from app.workers.celery_app import celery_app


def _parse_iso(ts_raw: object) -> datetime:
    if isinstance(ts_raw, datetime):
        return ts_raw.astimezone(UTC) if ts_raw.tzinfo else ts_raw.replace(tzinfo=UTC)
    if isinstance(ts_raw, (int, float)):
        return datetime.fromtimestamp(float(ts_raw), tz=UTC)
    if isinstance(ts_raw, str):
        parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float, str)):
        return int(value)
    return default


def _as_float(value: object, default: float = 0.0) -> float:
    if isinstance(value, (int, float, str)):
        return float(value)
    return default


def _as_str_or_none(value: object) -> str | None:
    return str(value) if value is not None else None


def parse_eve_messages(
    messages: list[dict[str, object]],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Normalize Suricata EVE messages into flow dicts and alert dicts."""
    flows: list[dict[str, object]] = []
    alerts: list[dict[str, object]] = []

    for msg in messages:
        event_type = str(msg.get("event_type", ""))
        ts = _parse_iso(msg.get("timestamp"))
        if event_type == "flow":
            flow_block = msg.get("flow")
            flow_dict = flow_block if isinstance(flow_block, dict) else {}
            pkts = _as_int(
                flow_dict.get("packets"),
                _as_int(flow_dict.get("pkts_toserver")) + _as_int(flow_dict.get("pkts_toclient")),
            )
            num_bytes = _as_int(
                flow_dict.get("bytes"),
                _as_int(flow_dict.get("bytes_toserver"))
                + _as_int(flow_dict.get("bytes_toclient")),
            )
            flows.append(
                {
                    "ts": ts.isoformat(),
                    "src_ip": str(msg.get("src_ip", "")),
                    "src_port": _as_int(msg.get("src_port")),
                    "dst_ip": str(msg.get("dest_ip", "")),
                    "dst_port": _as_int(msg.get("dest_port")),
                    "proto": str(msg.get("proto", "")).lower(),
                    "packets": pkts,
                    "bytes": num_bytes,
                    "duration": _as_float(flow_dict.get("duration")),
                }
            )
        elif event_type == "alert":
            alerts.append(msg)

    return flows, alerts


def parse_zeek_conn(messages: list[dict[str, object]]) -> list[dict[str, object]]:
    """Normalize Zeek conn.log records into Flow dicts."""
    flows: list[dict[str, object]] = []
    for msg in messages:
        ts = _parse_iso(msg.get("ts"))
        orig_pkts = _as_int(msg.get("orig_pkts"))
        resp_pkts = _as_int(msg.get("resp_pkts"))
        orig_bytes = _as_int(msg.get("orig_ip_bytes"))
        resp_bytes = _as_int(msg.get("resp_ip_bytes"))
        flows.append(
            {
                "ts": ts.isoformat(),
                "src_ip": str(msg.get("id.orig_h", msg.get("src_ip", ""))),
                "src_port": _as_int(msg.get("id.orig_p", msg.get("src_port", 0))),
                "dst_ip": str(msg.get("id.resp_h", msg.get("dst_ip", ""))),
                "dst_port": _as_int(msg.get("id.resp_p", msg.get("dst_port", 0))),
                "proto": str(msg.get("proto", "")).lower(),
                "packets": orig_pkts + resp_pkts,
                "bytes": orig_bytes + resp_bytes,
                "duration": _as_float(msg.get("duration")),
                "service": _as_str_or_none(msg.get("service")),
                "conn_state": _as_str_or_none(msg.get("conn_state")),
            }
        )
    return flows


@celery_app.task(name="app.workers.ingest.flow_writer.flush_flows", max_retries=3)  # type: ignore[untyped-decorator]
def flush_flows(batch: list[dict[str, object]]) -> int:
    """Consume from 'flows.raw' topic and batch insert into flows hypertable."""

    async def _write() -> int:
        async with async_session_factory() as session:
            repo = FlowRepository(session)
            flows = [
                Flow(
                    ts=_parse_iso(item.get("ts")),
                    src_ip=str(item.get("src_ip", "")),
                    src_port=_as_int(item.get("src_port")),
                    dst_ip=str(item.get("dst_ip", "")),
                    dst_port=_as_int(item.get("dst_port")),
                    proto=str(item.get("proto", "")),
                    packets=_as_int(item.get("packets")),
                    bytes=_as_int(item.get("bytes")),
                    duration=_as_float(item.get("duration")),
                    service=_as_str_or_none(item.get("service")),
                    conn_state=_as_str_or_none(item.get("conn_state")),
                )
                for item in batch
            ]
            return await repo.create_batch(flows)

    return asyncio.run(_write())


@celery_app.task(name="app.workers.ingest.flow_writer.consume_suricata_eve")  # type: ignore[untyped-decorator]
def consume_suricata_eve(messages: list[dict[str, object]]) -> int:
    """Parse EVE messages, normalize flows/alerts, and publish to Kafka topics."""
    flows, alerts = parse_eve_messages(messages)
    if flows:
        kafka_producer.send_batch_sync("flows.raw", flows)
    if alerts:
        kafka_producer.send_batch_sync("alerts.raw", alerts)
    return len(flows)


@celery_app.task(name="app.workers.ingest.flow_writer.consume_zeek_conn")  # type: ignore[untyped-decorator]
def consume_zeek_conn(messages: list[dict[str, object]]) -> int:
    """Parse Zeek conn.log records and publish normalized flows to 'flows.raw'."""
    flows = parse_zeek_conn(messages)
    if flows:
        kafka_producer.send_batch_sync("flows.raw", flows)
    return len(flows)
