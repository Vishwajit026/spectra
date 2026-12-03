from unittest.mock import AsyncMock, MagicMock, patch

from app.workers.fusion.consumer import fuse_alert_group, fuse_alerts


def test_fuse_alert_group_math_and_explanation_merge() -> None:
    alerts = [
        {
            "ts": "2026-01-01T00:00:01Z",
            "flow_id": 77,
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9",
            "src_port": 51000,
            "dst_port": 445,
            "proto": "tcp",
            "signature_score": 80.0,
            "confidence": 0.85,
            "mitre_technique_ids": ["T1021", "T1071"],
            "explanation": {"suricata": {"severity": 1}},
        },
        {
            "ts": "2026-01-01T00:00:02Z",
            "flow_id": 77,
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9",
            "proto": "tcp",
            "supervised_score": 100.0,
            "unsupervised_score": 60.0,
            "graph_score": 50.0,
            "mitre_technique_ids": ["T1071", "T1570"],
            "explanation": {"supervised": {"class": "lateral_movement"}},
        },
    ]

    fused = fuse_alert_group(77, alerts)
    # 0.4*80 + 0.35*100 + 0.15*60 + 0.1*50 = 32 + 35 + 9 + 5 = 81.0
    assert fused["threat_score"] == 81.0
    assert fused["severity"] == "high"
    assert fused["mitre_technique_ids"] == ["T1021", "T1071", "T1570"]
    assert "suricata" in fused["explanation"]
    assert "supervised" in fused["explanation"]


def test_fuse_alerts_persists_publishes_and_emits() -> None:
    raw = [
        {
            "ts": "2026-01-01T00:00:01Z",
            "flow_id": 88,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "proto": "tcp",
            "signature_score": 100.0,
            "supervised_score": 100.0,
            "unsupervised_score": 100.0,
            "graph_score": 100.0,
        }
    ]
    mock_publish = MagicMock()
    mock_save = AsyncMock(return_value=1)

    with (
        patch("app.workers.fusion.consumer.save_alerts_batch", mock_save),
        patch("app.workers.fusion.consumer.publish_alert", mock_publish),
        patch("app.workers.fusion.consumer.kafka_producer.send_batch_sync") as mock_kafka,
    ):
        count = fuse_alerts(raw)

    assert count == 1
    mock_save.assert_awaited_once()
    mock_publish.delay.assert_called_once()
    topic, payload = mock_kafka.call_args.args
    assert topic == "alerts.fused"
    assert payload[0]["threat_score"] == 100.0
