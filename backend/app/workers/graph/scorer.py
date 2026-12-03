from __future__ import annotations

import time
from typing import Any

import numpy as np

from app.core.logging import get_logger
from app.services.kafka_producer import kafka_producer
from app.workers.celery_app import celery_app
from app.workers.fusion.fusion import score_to_severity
from app.workers.graph.graph_builder import build_graph_batch, group_by_window
from app.workers.graph.model_loader import get_model
from app.workers.metrics import DETECTION_LATENCY, DETECTIONS_TOTAL

logger = get_logger(__name__)


@celery_app.task(
    bind=True,
    max_retries=3,
    queue="graph",
    name="app.workers.graph.scorer.score_windows",
)  # type: ignore[untyped-decorator]
def score_windows(self: object, messages: list[dict[str, Any]]) -> int:
    """Group flows into 5-min windows, run GNN node scoring, and emit to 'alerts.raw'."""
    if not messages:
        return 0

    with DETECTION_LATENCY.labels(source="graph").time():
        t_start = time.perf_counter()
        model = get_model()
        if model is None:
            for msg in messages:
                logger.warning(
                    "flow_scored",
                    flow_id=msg.get("id", msg.get("flow_id")),
                    source="graph",
                    score=0.0,
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                    degraded=True,
                )
            return 0

        windows = group_by_window(messages, window_sec=300)
        graphs = build_graph_batch(windows)
        node_scores = model.predict(graphs)

        split_points = np.cumsum([len(g.ip_list) for g in graphs])[:-1]
        per_graph_scores = np.split(node_scores, split_points) if len(graphs) > 1 else [node_scores]

        alerts: list[dict[str, Any]] = []
        for window, graph, scores in zip(windows, graphs, per_graph_scores, strict=False):
            for ip, raw_score in zip(graph.ip_list, scores, strict=False):
                t_node = time.perf_counter()
                score_01 = float(raw_score)
                graph_score = round(min(100.0, max(0.0, score_01 * 100.0)), 2)
                rep_flow = next(
                    (f for f in window if f.get("src_ip") == ip or f.get("dst_ip") == ip),
                    None,
                )
                if rep_flow is None:
                    continue

                flow_id = rep_flow.get("id", rep_flow.get("flow_id"))
                logger.info(
                    "flow_scored",
                    flow_id=flow_id,
                    source="graph",
                    score=graph_score,
                    latency_ms=round((time.perf_counter() - t_node) * 1000.0, 3),
                )
                if score_01 < 0.3:
                    continue

                alerts.append(
                    {
                        "ts": rep_flow.get("ts"),
                        "flow_id": flow_id,
                        "src_ip": str(rep_flow.get("src_ip", "")),
                        "dst_ip": str(rep_flow.get("dst_ip", "")),
                        "src_port": rep_flow.get("src_port"),
                        "dst_port": rep_flow.get("dst_port"),
                        "proto": str(rep_flow.get("proto", "tcp")).lower(),
                        "source": "graph",
                        "rule_id": "ml:graph:gnn",
                        "rule_name": "Graph Neural Network (Lateral Movement)",
                        "graph_score": graph_score,
                        "threat_score": graph_score,
                        "confidence": round(score_01, 3),
                        "severity": score_to_severity(graph_score),
                        "mitre_technique_ids": ["T1021", "T1080", "T1570"],
                        "explanation": {
                            "graph": {
                                "anomaly_score": round(score_01, 4),
                                "subgraph_ips": graph.ip_list[:10],
                                "techniques": ["T1021", "T1080", "T1570"],
                            }
                        },
                    }
                )

        if alerts:
            kafka_producer.send_batch_sync("alerts.raw", alerts)
    DETECTIONS_TOTAL.labels(source="graph").inc(len(alerts))
    return len(alerts)
