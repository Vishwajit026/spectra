from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import numpy.typing as npt
import onnxruntime as ort

from app.core.logging import get_logger
from app.workers.metrics import MODEL_LOAD_STATUS

logger = get_logger(__name__)

DEFAULT_AE_PATH = Path("/models/unsupervised/autoencoder.onnx")
DEFAULT_IF_PATH = Path("/models/unsupervised/isolation_forest.pkl")
DEFAULT_PERCENTILES_PATH = Path("/models/unsupervised/percentiles.json")


class UnsupervisedModel:
    """Autoencoder (ONNX) + Isolation Forest (sklearn) anomaly detector."""

    def __init__(
        self,
        ae_path: str | Path,
        if_path: str | Path,
        percentiles: list[float] | None = None,
    ) -> None:
        self.ae_session = ort.InferenceSession(
            str(ae_path),
            providers=["CPUExecutionProvider"],
        )
        self.if_model: Any = joblib.load(str(if_path))
        self.ae_input: str = self.ae_session.get_inputs()[0].name
        self.ae_output: str = self.ae_session.get_outputs()[0].name
        self.percentiles: npt.NDArray[np.float32] = np.asarray(
            percentiles if percentiles is not None else np.linspace(0.0, 1.0, 101),
            dtype=np.float32,
        )

    def score(
        self, X: npt.NDArray[np.float32]
    ) -> tuple[npt.NDArray[np.float32], npt.NDArray[np.float32]]:
        """Return (reconstruction_mse, isolation_forest_anomaly_scores)."""
        recon = np.asarray(
            self.ae_session.run([self.ae_output], {self.ae_input: X.astype(np.float32)})[0],
            dtype=np.float32,
        )
        mse = np.mean((X.astype(np.float32) - recon) ** 2, axis=1).astype(np.float32)
        if_scores = (-np.asarray(self.if_model.score_samples(X), dtype=np.float32)).astype(
            np.float32
        )
        return mse, if_scores


_model: UnsupervisedModel | None = None


def reset_model_cache() -> None:
    """Clear cached unsupervised model singleton."""
    global _model
    _model = None


def get_model(
    ae_path: Path | None = None,
    if_path: Path | None = None,
    percentiles_path: Path | None = None,
) -> UnsupervisedModel | None:
    """Load and cache unsupervised AE + IF artifacts, degrading gracefully if missing."""
    global _model
    if _model is not None:
        return _model

    target_ae = ae_path or DEFAULT_AE_PATH
    target_if = if_path or DEFAULT_IF_PATH
    target_pct = percentiles_path or DEFAULT_PERCENTILES_PATH

    if not target_ae.exists() or not target_if.exists():
        logger.warning(
            "unsupervised_model_missing",
            ae_path=str(target_ae),
            if_path=str(target_if),
        )
        MODEL_LOAD_STATUS.labels(model="unsupervised").set(0)
        return None

    percentiles: list[float] | None = None
    if target_pct.exists():
        try:
            raw_pct = json.loads(target_pct.read_text(encoding="utf-8"))
            if isinstance(raw_pct, list):
                percentiles = [float(x) for x in raw_pct]
        except Exception as exc:
            logger.warning("unsupervised_percentiles_load_failed", error=str(exc))

    try:
        _model = UnsupervisedModel(target_ae, target_if, percentiles=percentiles)
        MODEL_LOAD_STATUS.labels(model="unsupervised").set(1)
        logger.info("unsupervised_model_loaded", ae_path=str(target_ae), if_path=str(target_if))
        return _model
    except Exception as exc:
        logger.error("unsupervised_model_load_failed", error=str(exc))
        MODEL_LOAD_STATUS.labels(model="unsupervised").set(0)
        return None
