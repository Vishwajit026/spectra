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
from app.workers.unsupervised.feature_extractor import extract_unsupervised_features
from app.workers.unsupervised.model_loader import get_model

logger = get_logger(__name__)


def normalize_anomaly_scores(
    recon_errors: npt.NDArray[np.float32],
    if_scores: npt.NDArray[np.float32],
    percentiles: npt.NDArray[np.float32],
) -> npt.NDArray[np.float32]:
    """Normalize AE reconstruction MSE and IF anomaly score into 0-100 threat scores."""
    ae_norm = 1.0 - np.exp(-np.maximum(0.0, recon_errors))
    if_norm = 1.0 / (1.0 + np.exp(-if_scores))
    combined = 0.5 * ae_norm + 0.5 * if_norm

    if len(percentiles) >= 2 and float(np.max(percentiles)) > float(np.min(percentiles)):
        ranks = np.interp(
            combined,
            np.sort(percentiles),
            np.linspace(0.0, 100.0, len(percentiles)),
        )
        return np.clip(ranks, 0.0, 100.0).astype(np.float32)

    return np.clip(combined * 100.0, 0.0, 100.0).astype(np.float32)


def percentile_of_score(score_0_100: float, percentiles: npt.NDArray[np.float32]) -> float:
    """Return estimated percentile rank (0-100) for a normalized anomaly score."""
    if len(percentiles) == 0:
        return round(min(100.0, max(0.0, score_0_100)), 2)
    return round(min(100.0, max(0.0, score_0_100)), 2)


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="unsupervised",
    name="app.workers.unsupervised.scorer.score_flows",
)  # type: ignore[untyped-decorator]
def score_flows(self: object, messages: list[dict[str, Any]]) -> int:
    """Score a batch of Flow dicts with AE + IF models and emit alerts to 'alerts.raw'."""
    if not messages:
        return 0

    with DETECTION_LATENCY.labels(source="unsupervised").time():
        t_start = time.perf_counter()
        model = get_model()
        if model is None:
            for msg in messages:
                logger.warning(
                    "flow_scored",
                    flow_id=msg.get("id", msg.get("flow_id")),
                    source="unsupervised",
                    score=0.0,
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    degraded=True,
                )
            return 0

        X = extract_unsupervised_features(messages)
        recon_errors, if_scores = model.score(X)
        threat_scores = normalize_anomaly_scores(recon_errors, if_scores, model.percentiles)

        alerts: list[dict[str, Any]] = []
        for i, msg in enumerate(messages):
            t_flow = time.perf_counter()
            score = round(float(threat_scores[i]), 2)
            flow_id = msg.get("id", msg.get("flow_id"))

            logger.info(
                "flow_scored",
                flow_id=flow_id,
                source="unsupervised",
                score=score,
                latency_ms=round((time.perf_counter() - t_flow) * 1000.0, 3),
            )
            if score < 15.0:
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
                    "source": "unsupervised",
                    "rule_id": "ml:unsupervised:ensemble",
                    "rule_name": "Anomaly Detection (AE + IF)",
                    "unsupervised_score": score,
                    "threat_score": score,
                    "confidence": round(score / 100.0, 3),
                    "severity": score_to_severity(score),
                    "mitre_technique_ids": ["T1595.001"],
                    "explanation": {
                        "unsupervised": {
                            "reconstruction_error": round(float(recon_errors[i]), 6),
                            "isolation_forest_score": round(float(if_scores[i]), 6),
                            "percentile": percentile_of_score(score, model.percentiles),
                        }
                    },
                }
            )

        if alerts:
            kafka_producer.send_batch_sync("alerts.raw", alerts)
    DETECTIONS_TOTAL.labels(source="unsupervised").inc(len(alerts))
    return len(alerts)
