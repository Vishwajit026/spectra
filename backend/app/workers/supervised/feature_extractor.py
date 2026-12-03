from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

import numpy as np
import numpy.typing as npt
from ml.features.flow_features import (
    FEATURE_COLUMNS,
    extract_features,
    extract_features_batch,
)


def compute_window_stats(flows: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    """Compute lightweight per-source-IP behavioral aggregates for a flow batch."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for flow in flows:
        src_ip = str(flow.get("src_ip", ""))
        if src_ip:
            grouped[src_ip].append(flow)

    stats: dict[str, dict[str, float]] = {}
    for src_ip, ip_flows in grouped.items():
        total_bytes = sum(float(f.get("bytes", 0) or 0) for f in ip_flows)
        total_pkts = sum(float(f.get("packets", 0) or 0) for f in ip_flows)
        dst_ports = {f.get("dst_port") for f in ip_flows if f.get("dst_port") is not None}
        dst_ips = {f.get("dst_ip") for f in ip_flows if f.get("dst_ip") is not None}
        failed = sum(
            1
            for f in ip_flows
            if str(f.get("conn_state", "")).upper() in {"S0", "REJ", "RSTO", "RSTR"}
        )
        stats[src_ip] = {
            "flows_last_5min": float(len(ip_flows)),
            "bytes_last_5min": total_bytes,
            "unique_dst_ports_5min": float(len(dst_ports)),
            "unique_dst_ips_5min": float(len(dst_ips)),
            "failed_conn_ratio_5min": failed / len(ip_flows) if ip_flows else 0.0,
            "avg_packet_size_5min": total_bytes / total_pkts if total_pkts > 0 else 0.0,
        }
    return stats


def extract_supervised_features(
    flows: list[dict[str, Any]],
    window_stats: Mapping[str, Any] | None = None,
) -> npt.NDArray[np.float32]:
    """Extract shared feature matrix for supervised scoring."""
    stats = window_stats if window_stats is not None else compute_window_stats(flows)
    return extract_features_batch(flows, stats)


__all__ = [
    "FEATURE_COLUMNS",
    "compute_window_stats",
    "extract_features",
    "extract_features_batch",
    "extract_supervised_features",
]
