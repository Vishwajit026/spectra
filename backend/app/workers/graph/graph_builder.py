from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import numpy as np
import numpy.typing as npt


@dataclass
class FlowGraphData:
    """Graph representation of a flow window (hosts as nodes, flows as directed edges)."""

    x: npt.NDArray[np.float32]
    edge_index: npt.NDArray[np.int64]
    edge_attr: npt.NDArray[np.float32]
    y: npt.NDArray[np.int64]
    ip_list: list[str]


def _parse_epoch_seconds(ts_raw: object) -> float:
    if isinstance(ts_raw, (int, float)):
        return float(ts_raw)
    if isinstance(ts_raw, str):
        try:
            return float(ts_raw)
        except ValueError:
            parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            dt = parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
            return dt.timestamp()
    return datetime.now(UTC).timestamp()


def group_by_window(
    messages: list[dict[str, Any]],
    window_sec: int = 300,
) -> list[list[dict[str, Any]]]:
    """Group flow messages into fixed-duration time windows."""
    if not messages:
        return []
    buckets: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for msg in messages:
        epoch = _parse_epoch_seconds(msg.get("ts"))
        bucket_id = int(epoch // window_sec)
        buckets[bucket_id].append(msg)
    return [buckets[k] for k in sorted(buckets)]


def build_flow_graph(flows: list[dict[str, Any]], window: str = "5min") -> FlowGraphData:
    """Convert flows in a time window into host-node / flow-edge graph tensors."""
    _ = window
    ips = sorted(
        {str(f.get("src_ip", "")) for f in flows if f.get("src_ip")}
        | {str(f.get("dst_ip", "")) for f in flows if f.get("dst_ip")}
    )
    ip_to_idx = {ip: idx for idx, ip in enumerate(ips)}
    num_nodes = len(ips)
    node_feats = np.zeros((num_nodes, 16), dtype=np.float32)

    if num_nodes == 0 or not flows:
        return FlowGraphData(
            x=node_feats,
            edge_index=np.zeros((2, 0), dtype=np.int64),
            edge_attr=np.zeros((0, 3), dtype=np.float32),
            y=np.zeros(num_nodes, dtype=np.int64),
            ip_list=ips,
        )

    dst_ports_by_ip: dict[int, set[int]] = defaultdict(set)
    src_ports_by_ip: dict[int, set[int]] = defaultdict(set)
    peers_by_ip: dict[int, set[int]] = defaultdict(set)
    edge_srcs: list[int] = []
    edge_dsts: list[int] = []
    edge_attrs: list[list[float]] = []

    for f in flows:
        src_ip = str(f.get("src_ip", ""))
        dst_ip = str(f.get("dst_ip", ""))
        if src_ip not in ip_to_idx or dst_ip not in ip_to_idx:
            continue
        s = ip_to_idx[src_ip]
        d = ip_to_idx[dst_ip]
        num_bytes = float(f.get("bytes", 0) or 0)
        packets = float(f.get("packets", 0) or 0)
        duration = float(f.get("duration", 0) or 0)
        src_port = int(f.get("src_port", 0) or 0)
        dst_port = int(f.get("dst_port", 0) or 0)
        proto = str(f.get("proto", "")).lower()
        conn_state = str(f.get("conn_state", "")).upper()

        node_feats[s, 0] += 1.0  # out_degree
        node_feats[d, 1] += 1.0  # in_degree
        node_feats[s, 2] += num_bytes
        node_feats[d, 3] += num_bytes
        node_feats[s, 4] += packets
        node_feats[d, 5] += packets
        node_feats[s, 9] += duration
        node_feats[s, 15] += 1.0
        node_feats[d, 15] += 1.0

        if proto == "tcp":
            node_feats[s, 10] += 1.0
        elif proto == "udp":
            node_feats[s, 11] += 1.0
        if conn_state in {"S0", "REJ", "RSTO", "RSTR"}:
            node_feats[s, 12] += 1.0
        if src_port >= 49152:
            node_feats[s, 13] += 1.0
        if 0 < dst_port <= 1023:
            node_feats[s, 14] += 1.0

        dst_ports_by_ip[s].add(dst_port)
        src_ports_by_ip[s].add(src_port)
        peers_by_ip[s].add(d)
        peers_by_ip[d].add(s)

        edge_srcs.append(s)
        edge_dsts.append(d)
        edge_attrs.append([packets, num_bytes, duration])

    for idx in range(num_nodes):
        node_feats[idx, 6] = float(len(dst_ports_by_ip[idx]))
        node_feats[idx, 7] = float(len(src_ports_by_ip[idx]))
        node_feats[idx, 8] = float(len(peers_by_ip[idx]))
        out_deg = max(1.0, float(node_feats[idx, 0]))
        node_feats[idx, 9] /= out_deg
        node_feats[idx, 10] /= out_deg
        node_feats[idx, 11] /= out_deg
        node_feats[idx, 12] /= out_deg
        node_feats[idx, 13] /= out_deg
        node_feats[idx, 14] /= out_deg

    edge_index = (
        np.asarray([edge_srcs, edge_dsts], dtype=np.int64)
        if edge_srcs
        else np.zeros((2, 0), dtype=np.int64)
    )
    edge_attr = (
        np.asarray(edge_attrs, dtype=np.float32)
        if edge_attrs
        else np.zeros((0, 3), dtype=np.float32)
    )

    return FlowGraphData(
        x=node_feats,
        edge_index=edge_index,
        edge_attr=edge_attr,
        y=np.zeros(num_nodes, dtype=np.int64),
        ip_list=ips,
    )


def build_graph_batch(windows: list[list[dict[str, Any]]]) -> list[FlowGraphData]:
    """Build FlowGraphData objects for each time window."""
    return [build_flow_graph(w) for w in windows]
