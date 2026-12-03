from unittest.mock import MagicMock, patch

from app.workers.fusion.publisher import (
    publish_alert,
    publish_asset_update,
    publish_model_metric,
)


def test_fusion_publisher_channels() -> None:
    fake_redis = MagicMock()
    with patch("app.workers.fusion.publisher.Redis.from_url", return_value=fake_redis):
        publish_alert({"id": 1, "severity": "high"})
        publish_asset_update({"ip": "10.0.0.5", "threat_score": 80.0})
        publish_model_metric({"model_name": "iforest", "f1": 0.9})

    assert fake_redis.publish.call_count == 3
    channels = [call.args[0] for call in fake_redis.publish.call_args_list]
    assert channels == ["alerts:new", "assets:updated", "models:metrics"]
    assert fake_redis.close.call_count == 3
