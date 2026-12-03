from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt
import onnxruntime as ort

from app.core.logging import get_logger
from app.workers.graph.graph_builder import FlowGraphData
from app.workers.metrics import MODEL_LOAD_STATUS

logger = get_logger(__name__)

DEFAULT_GNN_ONNX_PATH = Path("/models/graph/gnn.onnx")
DEFAULT_GNN_TORCH_PATH = Path("/models/graph/gnn.pt")


class GNNModel:
    """CPU inference wrapper for GNN lateral-movement node scoring (ONNX or TorchScript)."""

    def __init__(self, model_path: str | Path) -> None:
        self.model_path = str(model_path)
        self._onnx_session: ort.InferenceSession | None = None
        self._torch_model: Any = None
        self._torch_mod: Any = None

        if self.model_path.endswith(".onnx"):
            self._onnx_session = ort.InferenceSession(
                self.model_path,
                providers=["CPUExecutionProvider"],
            )
        else:
            torch_mod = importlib.import_module("torch")
            self._torch_mod = torch_mod
            self._torch_model = torch_mod.jit.load(self.model_path, map_location="cpu")
            self._torch_model.eval()

    def predict(self, graphs: list[FlowGraphData]) -> npt.NDArray[np.float32]:
        """Return concatenated per-node anomaly scores in [0, 1] across all graphs."""
        if not graphs:
            return np.zeros((0,), dtype=np.float32)

        scores: list[npt.NDArray[np.float32]] = []
        for g in graphs:
            if len(g.ip_list) == 0:
                continue
            if self._onnx_session is not None:
                inputs = {
                    inp.name: (
                        g.x
                        if idx == 0
                        else g.edge_index
                        if idx == 1
                        else g.edge_attr
                    )
                    for idx, inp in enumerate(self._onnx_session.get_inputs())
                }
                out = np.asarray(self._onnx_session.run(None, inputs)[0], dtype=np.float32)
                scores.append(np.clip(out.reshape(-1), 0.0, 1.0))
            elif self._torch_model is not None and self._torch_mod is not None:
                with self._torch_mod.no_grad():
                    x_t = self._torch_mod.from_numpy(g.x)
                    ei_t = self._torch_mod.from_numpy(g.edge_index)
                    ea_t = self._torch_mod.from_numpy(g.edge_attr)
                    out_t = self._torch_model(x_t, ei_t, ea_t)
                    out = np.asarray(out_t.cpu().numpy(), dtype=np.float32).reshape(-1)
                    scores.append(np.clip(out, 0.0, 1.0))

        return np.concatenate(scores) if scores else np.zeros((0,), dtype=np.float32)


_model: GNNModel | None = None


def reset_model_cache() -> None:
    """Clear cached GNN model singleton."""
    global _model
    _model = None


def get_model(model_path: Path | None = None) -> GNNModel | None:
    """Load and cache GNN model (ONNX preferred, TorchScript fallback), degrading gracefully."""
    global _model
    if _model is not None:
        return _model

    candidates = [model_path] if model_path is not None else [
        DEFAULT_GNN_ONNX_PATH,
        DEFAULT_GNN_TORCH_PATH,
    ]
    target = next((p for p in candidates if p is not None and p.exists()), None)
    if target is None:
        logger.warning(
            "graph_model_missing",
            searched=[str(p) for p in candidates if p is not None],
        )
        MODEL_LOAD_STATUS.labels(model="graph").set(0)
        return None

    try:
        _model = GNNModel(target)
        MODEL_LOAD_STATUS.labels(model="graph").set(1)
        logger.info("graph_model_loaded", path=str(target))
        return _model
    except Exception as exc:
        logger.error("graph_model_load_failed", path=str(target), error=str(exc))
        MODEL_LOAD_STATUS.labels(model="graph").set(0)
        return None
