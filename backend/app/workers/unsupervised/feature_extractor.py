from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import numpy as np
import numpy.typing as npt

from app.workers.supervised.feature_extractor import (
    FEATURE_COLUMNS,
    compute_window_stats,
    extract_features,
    extract_features_batch,
    extract_supervised_features,
)


def extract_unsupervised_features(
    flows: list[dict[str, Any]],
    window_stats: Mapping[str, Any] | None = None,
) -> npt.NDArray[np.float32]:
    """Extract shared feature matrix for unsupervised anomaly scoring."""
    return extract_supervised_features(flows, window_stats)


__all__ = [
    "FEATURE_COLUMNS",
    "compute_window_stats",
    "extract_features",
    "extract_features_batch",
    "extract_unsupervised_features",
]
