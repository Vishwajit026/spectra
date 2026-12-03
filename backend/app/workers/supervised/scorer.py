from __future__ import annotations

import time
from typing import Any

import numpy as np
import numpy.typing as npt

from app.core.logging import get_logger
from app.services.kafka_producer import kafka_producer
from app.workers.celery_app import celery_app
from app.workers.fusion.fusion import score_to_severity
from app.workers.metrics import DETECTION_LATENCY, DETECTIONS_TOTAL
from app.workers.supervised.feature_extractor import (
    FEATURE_COLUMNS,
    extract_supervised_features,
)
from app.workers.supervised.model_loader import get_model

logger = get_logger(__name__)

CLASSES: list[str] = ["benign", "dos", "scan", "c2", "exfiltration", "lateral_movement"]

_CLASS_TO_MITRE: dict[str, list[str]] = {
    "benign": [],
    "dos": ["T1498", "T1499"],
    "scan": ["T1595.001", "T1046"],
    "c2": ["T1071.001", "T1573"],
    "exfiltration": ["T1041", "T1048"],
    "lateral_movement": ["T1021", "T1570"],
}


def classify_to_mitre(label: str) -> list[str]:
    """Map predicted attack class to MITRE ATT&CK technique IDs."""
    return list(_CLASS_TO_MITRE.get(label.lower(), ["T1071"]))


def compute_shap_sample(
    X: npt.NDArray[np.float32],
    probs: npt.NDArray[np.float32],
    max_samples: int = 100,
) -> npt.NDArray[np.float32]:
    """Compute SHAP-like feature attributions for up to 10% (max 100) of flows."""
    if len(X) == 0:
        return np.zeros((0, X.shape[1] if X.ndim == 2 else len(FEATURE_COLUMNS)), dtype=np.float32)
    sample_count = min(max_samples, max(1, len(X) // 10 if len(X) >= 10 else len(X)))
    X_sample = X[:sample_count]
    mean_vec = X_sample.mean(axis=0, keepdims=True)
    raw_std = X_sample.std(axis=0, keepdims=True)
    std_vec = np.where(raw_std > 1e-6, raw_std, 1.0)
    malicious_weight = (
        probs[:sample_count, 1]
        if probs.shape[1] > 1
        else probs[:sample_count, 0]
    ).reshape(-1, 1)
    return np.asarray(((X_sample - mean_vec) / std_vec) * malicious_weight, dtype=np.float32)


def get_top_shap(
    shap_row: npt.NDArray[np.float32] | None,
    feature_names: list[str],
    top_k: int = 5,
) -> list[dict[str, float | str]]:
    """Return top-k features sorted by absolute SHAP magnitude."""
    if shap_row is None or len(shap_row) == 0:
        return []
    indices = np.argsort(np.abs(shap_row))[::-1][:top_k]
    return [
        {
            "feature": feature_names[int(idx)],
            "value": round(float(shap_row[int(idx)]), 4),
        }
        for idx in indices
        if int(idx) < len(feature_names)
    ]


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="supervised",
    name="app.workers.supervised.scorer.score_flows",
)  # type: ignore[untyped-decorator]
def score_flows(self: object, messages: list[dict[str, Any]]) -> int:
    """Score a batch of Flow dicts with the supervised ONNX model and emit to 'alerts.raw'."""
    if not messages:
        return 0

    with DETECTION_LATENCY.labels(source="supervised").time():
        t_start = time.perf_counter()
        model = get_model()
        if model is None:
            for msg in messages:
                logger.warning(
                    "flow_scored",
                    flow_id=msg.get("id", msg.get("flow_id")),
                    source="supervised",
                    score=0.0,
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    degraded=True,
                )
            return 0

        X = extract_supervised_features(messages)
        probs, classes = model.predict(X)
        shap_values = compute_shap_sample(X, probs)

        alerts: list[dict[str, Any]] = []
        for i, msg in enumerate(messages):
            t_flow = time.perf_counter()
            if probs.shape[1] > 2:
                malicious_prob = float(1.0 - probs[i, 0])
            elif probs.shape[1] > 1:
                malicious_prob = float(probs[i, 1])
            else:
                malicious_prob = float(probs[i, 0])
            threat_score = round(min(100.0, max(0.0, malicious_prob * 100.0)), 2)
            class_idx = int(classes[i])
            class_name = CLASSES[class_idx] if class_idx < len(CLASSES) else f"class_{class_idx}"
            flow_id = msg.get("id", msg.get("flow_id"))

            logger.info(
                "flow_scored",
                flow_id=flow_id,
                source="supervised",
                score=threat_score,
                latency_ms=round((time.perf_counter() - t_flow) * 1000.0, 3),
            )
            if threat_score < 20.0:
                continue

            alerts.append(
                {
                    "ts": msg.get("ts"),
                    "flow_id": flow_id,
                    "src_ip": str(msg.get("src_ip", "")),
                    "dst_ip": str(msg.get("dst_ip", "")),
                    "src_port": msg.get("src_port"),
                    "dst_port": msg.get("dst_port"),
                    "proto": str(msg.get("proto", "tcp")).lower(),
                    "source": "supervised",
                    "rule_id": f"ml:supervised:{model.version}",
                    "rule_name": f"Supervised ML ({class_name})",
                    "supervised_score": threat_score,
                    "threat_score": threat_score,
                    "confidence": round(malicious_prob, 3),
                    "severity": score_to_severity(threat_score),
                    "mitre_technique_ids": classify_to_mitre(class_name),
                    "explanation": {
                        "supervised": {
                            "class": class_name,
                            "probability": round(malicious_prob, 4),
                            "shap_top5": get_top_shap(
                                shap_values[i] if i < len(shap_values) else None,
                                FEATURE_COLUMNS,
                            ),
                        }
                    },
                }
            )

        if alerts:
            kafka_producer.send_batch_sync("alerts.raw", alerts)
    DETECTIONS_TOTAL.labels(source="supervised").inc(len(alerts))
    return len(alerts)
