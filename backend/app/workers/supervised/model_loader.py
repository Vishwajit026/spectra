from __future__ import annotations

from pathlib import Path

import numpy as np
import numpy.typing as npt
import onnxruntime as ort

from app.core.logging import get_logger
from app.workers.metrics import MODEL_LOAD_STATUS

logger = get_logger(__name__)

DEFAULT_SUPERVISED_MODEL_PATH = Path("/models/supervised/latest.onnx")


class SupervisedModel:
    """ONNX Runtime CPU wrapper for supervised flow classification."""

    def __init__(self, model_path: str | Path, version: str = "1.0.0") -> None:
        self.model_path = str(model_path)
        self.version = version
        self.session = ort.InferenceSession(
            self.model_path,
            providers=["CPUExecutionProvider"],
        )
        self.input_name: str = self.session.get_inputs()[0].name
        self.output_names: list[str] = [o.name for o in self.session.get_outputs()]

    def predict(
        self, X: npt.NDArray[np.float32]
    ) -> tuple[npt.NDArray[np.float32], npt.NDArray[np.int64]]:
        """Run ONNX inference and return (probabilities, predicted_class_indices)."""
        raw_out = self.session.run(self.output_names, {self.input_name: X.astype(np.float32)})
        probs_raw = np.asarray(raw_out[0], dtype=np.float32)
        if probs_raw.ndim == 1:
            probs = np.column_stack([1.0 - probs_raw, probs_raw]).astype(np.float32)
        else:
            probs = probs_raw
        classes = probs.argmax(axis=1).astype(np.int64)
        return probs, classes


_model: SupervisedModel | None = None


def reset_model_cache() -> None:
    """Clear cached model singleton (used for hot-reload or tests)."""
    global _model
    _model = None


def get_model(model_path: Path | None = None) -> SupervisedModel | None:
    """Load and cache the supervised ONNX model, degrading gracefully if missing."""
    global _model
    if _model is not None:
        return _model

    target = model_path or DEFAULT_SUPERVISED_MODEL_PATH
    if not target.exists():
        logger.warning("supervised_model_missing", path=str(target))
        MODEL_LOAD_STATUS.labels(model="supervised").set(0)
        return None

    try:
        _model = SupervisedModel(target)
        MODEL_LOAD_STATUS.labels(model="supervised").set(1)
        logger.info("supervised_model_loaded", path=str(target), version=_model.version)
        return _model
    except Exception as exc:
        logger.error("supervised_model_load_failed", path=str(target), error=str(exc))
        MODEL_LOAD_STATUS.labels(model="supervised").set(0)
        return None
