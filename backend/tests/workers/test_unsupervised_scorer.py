from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np

from app.workers.unsupervised.model_loader import get_model, reset_model_cache
from app.workers.unsupervised.scorer import normalize_anomaly_scores, score_flows


def test_normalize_anomaly_scores_bounds() -> None:
    recon = np.asarray([0.01, 5.0], dtype=np.float32)
    if_scores = np.asarray([-2.0, 3.0], dtype=np.float32)
    percentiles = np.linspace(0.0, 1.0, 101, dtype=np.float32)
    scores = normalize_anomaly_scores(recon, if_scores, percentiles)
    assert scores.shape == (2,)
    assert 0.0 <= float(scores[0]) <= float(scores[1]) <= 100.0


def test_unsupervised_scorer_emits_alerts() -> None:
    mock_model = MagicMock()
    mock_model.percentiles = np.linspace(0.0, 1.0, 101, dtype=np.float32)
    mock_model.score.return_value = (
        np.asarray([4.2, 0.0], dtype=np.float32),
        np.asarray([2.5, -5.0], dtype=np.float32),
    )
    flows = [
        {
            "id": 201,
            "ts": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.50",
            "dst_ip": "10.0.0.99",
            "src_port": 55555,
            "dst_port": 22,
            "proto": "tcp",
            "packets": 500,
            "bytes": 120000,
            "duration": 0.5,
        },
        {
            "id": 202,
            "ts": "2026-01-01T00:00:01Z",
            "src_ip": "10.0.0.51",
            "dst_ip": "10.0.0.100",
            "src_port": 55556,
            "dst_port": 443,
            "proto": "tcp",
            "packets": 2,
            "bytes": 128,
            "duration": 0.1,
        },
    ]

    with (
        patch("app.workers.unsupervised.scorer.get_model", return_value=mock_model),
        patch("app.workers.unsupervised.scorer.kafka_producer.send_batch_sync") as mock_send,
    ):
        count = score_flows(flows)

    assert count == 1
    topic, payload = mock_send.call_args.args
    assert topic == "alerts.raw"
    assert payload[0]["flow_id"] == 201
    assert payload[0]["unsupervised_score"] >= 15.0


def test_unsupervised_graceful_degradation(tmp_path: Path) -> None:
    reset_model_cache()
    assert get_model(tmp_path / "ae.onnx", tmp_path / "if.pkl") is None

    with patch("app.workers.unsupervised.scorer.get_model", return_value=None):
        assert score_flows([{"id": 1, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}]) == 0
