import asyncio
import json

from kafka import KafkaProducer

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class SpectraKafkaProducer:
    """Thread-safe lazy Kafka producer wrapper for ingestion pipelines."""

    def __init__(self) -> None:
        self._producer: KafkaProducer | None = None

    def _get_producer(self) -> KafkaProducer:
        if self._producer is None:
            settings = get_settings()
            self._producer = KafkaProducer(
                bootstrap_servers=settings.kafka_bootstrap_servers,
                value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
                acks="all",
                retries=3,
            )
        return self._producer

    def send_batch_sync(self, topic: str, messages: list[dict[str, object]]) -> int:
        """Synchronously send a batch of JSON-serializable messages to a Kafka topic."""
        if not messages:
            return 0
        producer = self._get_producer()
        for msg in messages:
            producer.send(topic, value=msg)
        producer.flush()
        logger.info("kafka_batch_sent", topic=topic, count=len(messages))
        return len(messages)

    async def send_batch(self, topic: str, messages: list[dict[str, object]]) -> int:
        """Asynchronously send a batch of messages to a Kafka topic."""
        return await asyncio.to_thread(self.send_batch_sync, topic, messages)

    def close(self) -> None:
        """Flush and close the underlying Kafka producer."""
        if self._producer is not None:
            self._producer.close()
            self._producer = None


kafka_producer = SpectraKafkaProducer()
