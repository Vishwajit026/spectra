"""Shared Prometheus metrics for Spectra detection workers."""

from prometheus_client import Counter, Gauge, Histogram

DETECTIONS_TOTAL = Counter(
    "detections_total",
    "Total detections emitted by worker source",
    ["source"],
)
DETECTION_LATENCY = Histogram(
    "detection_latency_seconds",
    "Detection batch processing latency in seconds",
    ["source"],
)
MODEL_LOAD_STATUS = Gauge(
    "model_load_status",
    "Model loaded status (1=loaded, 0=missing/error)",
    ["model"],
)
