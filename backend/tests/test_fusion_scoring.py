from unittest.mock import AsyncMock, patch

from app.workers.fusion.fusion import fuse_alerts, score_to_severity


def test_score_to_severity_thresholds() -> None:
    assert score_to_severity(95.0) == "critical"
    assert score_to_severity(75.0) == "high"
    assert score_to_severity(45.0) == "medium"
    assert score_to_severity(25.0) == "low"
    assert score_to_severity(5.0) == "info"


def test_fuse_alerts_weighted_ensemble() -> None:
    raw: list[dict[str, object]] = [
        {
            "ts": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "proto": "tcp",
            "signature_score": 80.0,
            "supervised_score": 90.0,
            "unsupervised_score": 60.0,
            "graph_score": 50.0,
        }
    ]
    # 0.4*80 + 0.35*90 + 0.15*60 + 0.1*50 = 32 + 31.5 + 9 + 5 = 77.5
    with (
        patch(
            "app.workers.fusion.fusion.save_alerts_batch",
            new_callable=AsyncMock,
            return_value=1,
        ),
        patch("app.workers.fusion.fusion.publish_alert.delay") as mock_pub,
    ):
        fused = fuse_alerts(raw)
        assert len(fused) == 1
        assert fused[0]["threat_score"] == 77.5
        assert fused[0]["confidence"] == 0.9
        assert fused[0]["severity"] == "high"
        mock_pub.assert_called_once()
