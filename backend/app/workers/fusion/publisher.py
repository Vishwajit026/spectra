import json

from redis import Redis

from app.core.config import get_settings
from app.workers.celery_app import celery_app


def _publish(channel: str, payload: dict[str, object]) -> None:
    settings = get_settings()
    client = Redis.from_url(settings.redis_url)
    try:
        client.publish(channel, json.dumps(payload, default=str))
    finally:
        client.close()


@celery_app.task(name="app.workers.fusion.publisher.publish_alert")  # type: ignore[untyped-decorator]
def publish_alert(alert_dict: dict[str, object]) -> None:
    """Publish a scored alert to Redis 'alerts:new' channel."""
    _publish("alerts:new", alert_dict)


@celery_app.task(name="app.workers.fusion.publisher.publish_asset_update")  # type: ignore[untyped-decorator]
def publish_asset_update(asset_dict: dict[str, object]) -> None:
    """Publish an asset update to Redis 'assets:updated' channel."""
    _publish("assets:updated", asset_dict)


@celery_app.task(name="app.workers.fusion.publisher.publish_model_metric")  # type: ignore[untyped-decorator]
def publish_model_metric(metric_dict: dict[str, object]) -> None:
    """Publish a model metric update to Redis 'models:metrics' channel."""
    _publish("models:metrics", metric_dict)
