from __future__ import annotations

import json
from typing import Any

from kafka import KafkaConsumer

from app.core.config import get_settings
from app.core.logging import get_logger
from app.workers.unsupervised.scorer import score_flows

logger = get_logger(__name__)


def consume_flows_batch(max_batches: int | None = None) -> int:
    """Consume batches from Kafka 'flows.raw' and dispatch to unsupervised scorer."""
    settings = get_settings()
    batch_size = min(1000, max(100, settings.ingest_batch_size))
    consumer = KafkaConsumer(
        "flows.raw",
        bootstrap_servers=settings.kafka_bootstrap_servers,
        group_id=f"{settings.kafka_consumer_group}-unsupervised",
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        auto_offset_reset="latest",
        enable_auto_commit=True,
        max_poll_records=batch_size,
    )
    processed = 0
    batches = 0
    try:
        while max_batches is None or batches < max_batches:
            records = consumer.poll(timeout_ms=1000, max_records=batch_size)
            batch: list[dict[str, Any]] = []
            for msgs in records.values():
                for msg in msgs:
                    if isinstance(msg.value, dict):
                        batch.append(msg.value)
            if batch:
                processed += int(score_flows(batch))
            batches += 1
    finally:
        consumer.close()
    return processed
