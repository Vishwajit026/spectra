from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
from ml.features.flow_features import FEATURE_COLUMNS, extract_features_batch

from app.workers.supervised.model_loader import get_model, reset_model_cache
from app.workers.supervised.scorer import compute_shap_sample, get_top_shap, score_flows


def test_shared_feature_extraction_shape() -> None:
    flows = [
        {
            "id": 1,
            "ts": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 55000,
            "dst_port": 443,
            "proto": "tcp",
            "packets": 12,
            "bytes": 2400,
            "duration": 1.5,
            "conn_state": "SF",
            "ssl": {"version": "TLSv13", "server_name": "api.example.com", "cert_valid": True},
        }
    ]
    X = extract_features_batch(flows)
    assert X.shape == (1, len(FEATURE_COLUMNS))
    assert X.dtype == np.float32


def test_supervised_scorer_emits_alerts_and_shap() -> None:
    mock_model = MagicMock()
    mock_model.version = "1.2.0"
    mock_model.predict.return_value = (
        np.asarray([[0.1, 0.9], [0.95, 0.05]], dtype=np.float32),
        np.asarray([1, 0], dtype=np.int64),
    )
    flows = [
        {
            "id": 10,
            "ts": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.10",
            "dst_ip": "198.51.100.5",
            "src_port": 51000,
            "dst_port": 80,
            "proto": "tcp",
            "packets": 100,
            "bytes": 50000,
            "duration": 2.0,
        },
        {
            "id": 11,
            "ts": "2026-01-01T00:00:01Z",
            "src_ip": "10.0.0.11",
            "dst_ip": "10.0.0.12",
            "src_port": 51001,
            "dst_port": 443,
            "proto": "tcp",
            "packets": 5,
            "bytes": 500,
            "duration": 0.2,
        },
    ]

    with (
        patch("app.workers.supervised.scorer.get_model", return_value=mock_model),
        patch("app.workers.supervised.scorer.kafka_producer.send_batch_sync") as mock_send,
    ):
        count = score_flows(flows)

    assert count == 1
    topic, payload = mock_send.call_args.args
    assert topic == "alerts.raw"
    assert payload[0]["flow_id"] == 10
    assert payload[0]["supervised_score"] == 90.0
    assert len(payload[0]["explanation"]["supervised"]["shap_top5"]) == 5


def test_supervised_graceful_degradation_when_model_missing(tmp_path: Path) -> None:
    reset_model_cache()
    missing = tmp_path / "does_not_exist.onnx"
    assert get_model(missing) is None

    with patch("app.workers.supervised.scorer.get_model", return_value=None):
        assert score_flows([{"id": 99, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}]) == 0


def test_shap_helper_shapes() -> None:
    X = np.random.rand(20, len(FEATURE_COLUMNS)).astype(np.float32)
    probs = np.tile(np.asarray([[0.2, 0.8]], dtype=np.float32), (20, 1))
    shap_vals = compute_shap_sample(X, probs)
    assert shap_vals.shape == (2, len(FEATURE_COLUMNS))
    top5 = get_top_shap(shap_vals[0], FEATURE_COLUMNS)
    assert len(top5) == 5
