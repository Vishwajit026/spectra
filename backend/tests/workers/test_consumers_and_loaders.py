from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import numpy as np

from app.services.kafka_producer import SpectraKafkaProducer
from app.workers.fusion.consumer import consume_alerts_raw_batch
from app.workers.graph.consumer import consume_flows_batch as consume_graph_batch
from app.workers.graph.graph_builder import build_flow_graph
from app.workers.graph.model_loader import GNNModel
from app.workers.graph.model_loader import get_model as get_gnn_model
from app.workers.graph.model_loader import reset_model_cache as reset_gnn
from app.workers.model_sync import reload_all_models
from app.workers.supervised.consumer import consume_flows_batch as consume_sup_batch
from app.workers.supervised.model_loader import SupervisedModel
from app.workers.supervised.model_loader import get_model as get_sup_model
from app.workers.supervised.model_loader import reset_model_cache as reset_sup
from app.workers.unsupervised.consumer import consume_flows_batch as consume_unsup_batch
from app.workers.unsupervised.model_loader import UnsupervisedModel
from app.workers.unsupervised.model_loader import get_model as get_unsup_model
from app.workers.unsupervised.model_loader import reset_model_cache as reset_unsup


def _fake_consumer(payload: dict[str, object]) -> MagicMock:
    consumer = MagicMock()
    consumer.poll.return_value = {"tp": [SimpleNamespace(value=payload)]}
    return consumer


def test_kafka_consumer_loops() -> None:
    sample = {"id": 1, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}
    with (
        patch("app.workers.supervised.consumer.KafkaConsumer", return_value=_fake_consumer(sample)),
        patch("app.workers.supervised.consumer.score_flows", return_value=2),
    ):
        assert consume_sup_batch(max_batches=1) == 2

    with (
        patch(
            "app.workers.unsupervised.consumer.KafkaConsumer",
            return_value=_fake_consumer(sample),
        ),
        patch("app.workers.unsupervised.consumer.score_flows", return_value=3),
    ):
        assert consume_unsup_batch(max_batches=1) == 3

    with (
        patch("app.workers.graph.consumer.KafkaConsumer", return_value=_fake_consumer(sample)),
        patch("app.workers.graph.consumer.score_windows", return_value=4),
    ):
        assert consume_graph_batch(max_batches=1) == 4

    with (
        patch("app.workers.fusion.consumer.KafkaConsumer", return_value=_fake_consumer(sample)),
        patch("app.workers.fusion.consumer.fuse_alerts", return_value=5),
    ):
        assert consume_alerts_raw_batch(max_batches=1) == 5


def test_model_loaders_and_hot_reload(tmp_path: Path) -> None:
    sup_file = tmp_path / "sup.onnx"
    sup_file.write_bytes(b"onnx")
    mock_session = MagicMock()
    mock_session.get_inputs.return_value = [SimpleNamespace(name="x")]
    mock_session.get_outputs.return_value = [SimpleNamespace(name="probs")]
    mock_session.run.return_value = [np.asarray([[0.2, 0.8]], dtype=np.float32)]

    reset_sup()
    with patch(
        "app.workers.supervised.model_loader.ort.InferenceSession",
        return_value=mock_session,
    ):
        sup_model = get_sup_model(sup_file)
        assert isinstance(sup_model, SupervisedModel)
        probs, classes = sup_model.predict(np.zeros((1, 4), dtype=np.float32))
        assert probs.shape == (1, 2)
        assert int(classes[0]) == 1

    ae_file = tmp_path / "ae.onnx"
    if_file = tmp_path / "if.pkl"
    pct_file = tmp_path / "percentiles.json"
    ae_file.write_bytes(b"ae")
    if_file.write_bytes(b"if")
    pct_file.write_text("[0.0, 0.5, 1.0]", encoding="utf-8")

    ae_session = MagicMock()
    ae_session.get_inputs.return_value = [SimpleNamespace(name="x")]
    ae_session.get_outputs.return_value = [SimpleNamespace(name="recon")]
    ae_session.run.return_value = [np.zeros((1, 4), dtype=np.float32)]
    fake_if = MagicMock()
    fake_if.score_samples.return_value = np.asarray([-1.5], dtype=np.float32)

    reset_unsup()
    with (
        patch(
            "app.workers.unsupervised.model_loader.ort.InferenceSession",
            return_value=ae_session,
        ),
        patch("app.workers.unsupervised.model_loader.joblib.load", return_value=fake_if),
    ):
        unsup_model = get_unsup_model(ae_file, if_file, pct_file)
        assert isinstance(unsup_model, UnsupervisedModel)
        mse, if_scores = unsup_model.score(np.ones((1, 4), dtype=np.float32))
        assert float(mse[0]) == 1.0
        assert float(if_scores[0]) == 1.5

    gnn_file = tmp_path / "gnn.onnx"
    gnn_file.write_bytes(b"gnn")
    gnn_session = MagicMock()
    gnn_session.get_inputs.return_value = [
        SimpleNamespace(name="x"),
        SimpleNamespace(name="edge_index"),
        SimpleNamespace(name="edge_attr"),
    ]
    gnn_session.run.return_value = [np.asarray([0.7, 0.2], dtype=np.float32)]

    reset_gnn()
    with patch("app.workers.graph.model_loader.ort.InferenceSession", return_value=gnn_session):
        gnn_model = get_gnn_model(gnn_file)
        assert isinstance(gnn_model, GNNModel)
        g = build_flow_graph(
            [{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "bytes": 100, "packets": 2}]
        )
        preds = gnn_model.predict([g])
        assert preds.shape == (2,)

    mock_s3 = MagicMock()
    mock_s3.list_objects_v2.return_value = {"Contents": [{"Key": "supervised/latest.onnx"}]}
    assert reload_all_models(local_dir=tmp_path, s3_client=mock_s3) == 1


def test_kafka_producer_wrapper() -> None:
    prod = SpectraKafkaProducer()
    fake_kp = MagicMock()
    with patch("app.services.kafka_producer.KafkaProducer", return_value=fake_kp):
        assert prod.send_batch_sync("alerts.raw", []) == 0
        assert prod.send_batch_sync("alerts.raw", [{"id": 1}]) == 1
        fake_kp.send.assert_called_once()
        fake_kp.flush.assert_called_once()
        prod.close()
        fake_kp.close.assert_called_once()
