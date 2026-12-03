from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np

from app.workers.graph.consumer import score_windows
from app.workers.graph.graph_builder import build_flow_graph, group_by_window
from app.workers.graph.model_loader import get_model, reset_model_cache


def test_build_flow_graph_and_windows() -> None:
    flows = [
        {
            "id": 1,
            "ts": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 50000,
            "dst_port": 445,
            "proto": "tcp",
            "packets": 10,
            "bytes": 1000,
            "duration": 0.5,
        },
        {
            "id": 2,
            "ts": "2026-01-01T00:10:00Z",
            "src_ip": "10.0.0.2",
            "dst_ip": "10.0.0.3",
            "src_port": 50001,
            "dst_port": 22,
            "proto": "tcp",
            "packets": 20,
            "bytes": 2000,
            "duration": 1.0,
        },
    ]
    windows = group_by_window(flows, window_sec=300)
    assert len(windows) == 2

    graph = build_flow_graph(flows)
    assert graph.x.shape == (3, 16)
    assert graph.edge_index.shape == (2, 2)
    assert graph.edge_attr.shape == (2, 3)


def test_graph_consumer_emits_lateral_movement_alerts() -> None:
    mock_model = MagicMock()
    mock_model.predict.return_value = np.asarray([0.85, 0.1], dtype=np.float32)

    flows = [
        {
            "id": 301,
            "ts": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9",
            "src_port": 54000,
            "dst_port": 445,
            "proto": "tcp",
            "packets": 15,
            "bytes": 4096,
            "duration": 0.4,
        }
    ]

    with (
        patch("app.workers.graph.scorer.get_model", return_value=mock_model),
        patch("app.workers.graph.scorer.kafka_producer.send_batch_sync") as mock_send,
    ):
        count = score_windows(flows)

    assert count == 1
    topic, payload = mock_send.call_args.args
    assert topic == "alerts.raw"
    assert payload[0]["source"] == "graph"
    assert payload[0]["graph_score"] == 85.0
    assert payload[0]["mitre_technique_ids"] == ["T1021", "T1080", "T1570"]


def test_graph_graceful_degradation(tmp_path: Path) -> None:
    reset_model_cache()
    assert get_model(tmp_path / "missing_gnn.onnx") is None

    with patch("app.workers.graph.scorer.get_model", return_value=None):
        assert score_windows([{"id": 1, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}]) == 0
