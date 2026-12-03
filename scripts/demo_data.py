"""Generate deterministic 50k flows + 500 alerts (CIC-IDS2018 subset) for instant demo."""

from __future__ import annotations

import asyncio
import random
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import insert

from app.core.database import async_session_factory
from app.db.models.alert import Alert
from app.db.models.flow import Flow
from app.services.kafka_producer import kafka_producer

SEED = 42
BASE_TS = datetime(2026, 1, 15, 9, 0, 0, tzinfo=UTC)

ATTACK_PROFILES: list[tuple[str, str, str, list[str], float, int]] = [
    ("T1110", "SSH Brute Force", "high", ["T1110"], 82.0, 22),
    ("T1595.001", "Active Port Scan", "medium", ["T1595.001"], 55.0, 445),
    ("T1071.001", "C2 HTTP Beacon", "critical", ["T1071.001"], 94.0, 443),
    ("T1021.002", "SMB Lateral Movement", "high", ["T1021.002"], 78.0, 445),
]


def load_cic_ids_sample(n_flows: int = 50_000, seed: int = SEED) -> list[dict[str, Any]]:
    """Generate deterministic CIC-IDS2018-like flow records."""
    rng = random.Random(seed)
    internal_ips = [f"10.0.{i // 25}.{i % 25 + 1}" for i in range(1, 51)]
    external_ips = [f"198.51.100.{i}" for i in range(1, 31)]
    protos = ["tcp", "udp", "icmp"]
    ports = [22, 53, 80, 443, 445, 3389, 8080]

    flows: list[dict[str, Any]] = []
    for idx in range(n_flows):
        ts = BASE_TS + timedelta(seconds=idx // 20)
        src_ip = rng.choice(internal_ips)
        dst_ip = rng.choice(external_ips if idx % 3 == 0 else internal_ips)
        proto = rng.choice(protos)
        dst_port = rng.choice(ports)
        packets = rng.randint(2, 500)
        num_bytes = packets * rng.randint(64, 1400)
        flows.append(
            {
                "ts": ts,
                "src_ip": src_ip,
                "src_port": rng.randint(49152, 65535),
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "proto": proto,
                "packets": packets,
                "bytes": num_bytes,
                "duration": round(rng.uniform(0.01, 12.5), 3),
                "threat_score": 0.0,
                "anomaly_score": 0.0,
            }
        )
    return flows


def generate_demo_alerts(
    flows: list[dict[str, Any]],
    n_alerts: int = 500,
    seed: int = SEED,
) -> list[dict[str, Any]]:
    """Generate deterministic attack alerts referencing the demo flows."""
    rng = random.Random(seed)
    alerts: list[dict[str, Any]] = []
    if not flows:
        return alerts

    for i in range(n_alerts):
        flow = flows[(i * max(1, len(flows) // n_alerts)) % len(flows)]
        rule_id, rule_name, severity, techs, score, dst_port = ATTACK_PROFILES[
            i % len(ATTACK_PROFILES)
        ]
        alerts.append(
            {
                "ts": flow["ts"],
                "src_ip": flow["src_ip"],
                "dst_ip": flow["dst_ip"],
                "src_port": flow["src_port"],
                "dst_port": dst_port,
                "proto": "tcp",
                "source": "fusion",
                "rule_id": f"demo:{rule_id}",
                "rule_name": rule_name,
                "threat_score": round(min(100.0, score + rng.uniform(-5.0, 5.0)), 1),
                "confidence": 0.9,
                "severity": severity,
                "mitre_technique_ids": techs,
                "explanation": {"demo": True, "profile": rule_name},
            }
        )
    return alerts


async def load_demo_data() -> tuple[int, int]:
    """Load 50k flows and 500 alerts into TimescaleDB and Kafka."""
    flows = load_cic_ids_sample(50_000)
    alerts = generate_demo_alerts(flows, 500)

    async with async_session_factory() as session:
        chunk_size = 5000
        for start in range(0, len(flows), chunk_size):
            await session.execute(insert(Flow), flows[start : start + chunk_size])
        await session.execute(insert(Alert), alerts)
        await session.commit()

    kafka_producer.send_batch_sync("flows.raw", flows[:1000])
    kafka_producer.send_batch_sync("alerts.raw", alerts)
    print(f"Loaded {len(flows)} flows, {len(alerts)} alerts")
    return len(flows), len(alerts)


if __name__ == "__main__":
    asyncio.run(load_demo_data())
