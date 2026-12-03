from pathlib import Path
from unittest.mock import MagicMock

from app.workers.model_sync import sync_models


def test_sync_models_downloads_versioned_artifacts(tmp_path: Path) -> None:
    mock_s3 = MagicMock()
    mock_s3.list_objects_v2.return_value = {
        "Contents": [
            {"Key": "supervised/"},
            {"Key": "supervised/latest.onnx"},
            {"Key": "unsupervised/autoencoder.onnx"},
            {"Key": "graph/gnn.onnx"},
        ]
    }

    downloaded = sync_models(local_dir=tmp_path, bucket="models", s3_client=mock_s3)

    assert len(downloaded) == 3
    assert mock_s3.download_file.call_count == 3
    assert (tmp_path / "supervised" / "latest.onnx").parent.exists()
    assert (tmp_path / "unsupervised" / "autoencoder.onnx").parent.exists()
    assert (tmp_path / "graph" / "gnn.onnx").parent.exists()
