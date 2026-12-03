from __future__ import annotations

import json
import os
import zlib
from collections import defaultdict
from typing import Any, cast

import numpy as np
import numpy.typing as npt
from sklearn.cluster import DBSCAN

from app.workers.fusion.fusion import score_to_severity

DEFAULT_TECHNIQUE_WEIGHTS: dict[str, dict[str, float]] = {
    "T1071.001": {"suricata": 0.6, "supervised": 0.3, "unsupervised": 0.1, "graph": 0.0},
    "T1021": {"suricata": 0.2, "supervised": 0.3, "unsupervised": 0.2, "graph": 0.3},
    "T1595.001": {"suricata": 0.4, "supervised": 0.4, "unsupervised": 0.2, "graph": 0.0},
    "default": {"suricata": 0.4, "supervised": 0.35, "unsupervised": 0.15, "graph": 0.1},
}

DEFAULT_SUPPRESSION_RULES: list[dict[str, Any]] = [
    {
        "source": "suricata",
        "rule_id": "1000001",
        "suppress_if": {"source": "supervised", "min_score": 80.0},
    }
]


def load_technique_weights() -> dict[str, dict[str, float]]:
    """Load technique weights from FUSION_TECHNIQUE_WEIGHTS_JSON env or defaults."""
    raw = os.getenv("FUSION_TECHNIQUE_WEIGHTS_JSON")
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return cast(dict[str, dict[str, float]], parsed)
        except json.JSONDecodeError:
            pass
    return DEFAULT_TECHNIQUE_WEIGHTS


def load_suppression_rules() -> list[dict[str, Any]]:
    """Load suppression rules from FUSION_SUPPRESSION_RULES_JSON env or defaults."""
    raw = os.getenv("FUSION_SUPPRESSION_RULES_JSON")
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return cast(list[dict[str, Any]], parsed)
        except json.JSONDecodeError:
            pass
    return DEFAULT_SUPPRESSION_RULES


TECHNIQUE_WEIGHTS: dict[str, dict[str, float]] = load_technique_weights()
SUPPRESSION_RULES: list[dict[str, Any]] = load_suppression_rules()

_SCORE_FIELDS: dict[str, str] = {
    "suricata": "signature_score",
    "supervised": "supervised_score",
    "unsupervised": "unsupervised_score",
    "graph": "graph_score",
}


def _to_float(val: object, default: float = 0.0) -> float:
    if isinstance(val, (int, float, str)) and not isinstance(val, bool):
        try:
            return float(val)
        except ValueError:
            return default
    return default


def _hash_ip(ip: str) -> int:
    return zlib.crc32(ip.encode("utf-8")) if ip else 0


def group_by_flow(raw_alerts: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group raw alerts by flow_id, falling back to (src_ip, dst_ip, ts)."""
    by_flow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in raw_alerts:
        fid = alert.get("flow_id")
        key = (
            f"flow:{fid}"
            if fid is not None
            else f"{alert.get('src_ip', '')}:{alert.get('dst_ip', '')}:{alert.get('ts', '')}"
        )
        by_flow[key].append(alert)
    return by_flow


def _select_weights(techniques: list[str]) -> dict[str, float]:
    for tech in techniques:
        if tech in TECHNIQUE_WEIGHTS:
            return TECHNIQUE_WEIGHTS[tech]
        prefix = tech.split(".", 1)[0]
        if prefix in TECHNIQUE_WEIGHTS:
            return TECHNIQUE_WEIGHTS[prefix]
    return TECHNIQUE_WEIGHTS["default"]


def apply_suppression(
    alerts: list[dict[str, Any]],
    rules: list[dict[str, Any]] = SUPPRESSION_RULES,
) -> list[dict[str, Any]]:
    """Filter out alerts matched by active suppression rules."""
    if not rules or not alerts:
        return alerts

    max_by_source: dict[str, float] = {}
    for a in alerts:
        src = str(a.get("source", ""))
        score_field = _SCORE_FIELDS.get(src, "threat_score")
        val = _to_float(a.get(score_field, a.get("threat_score")))
        max_by_source[src] = max(max_by_source.get(src, 0.0), val)

    kept: list[dict[str, Any]] = []
    for alert in alerts:
        suppressed = False
        for rule in rules:
            if (
                str(alert.get("source", "")) == str(rule.get("source", ""))
                and str(alert.get("rule_id", "")) == str(rule.get("rule_id", ""))
            ):
                cond = rule.get("suppress_if", {})
                cond_src = str(cond.get("source", ""))
                min_score = _to_float(cond.get("min_score"))
                if max_by_source.get(cond_src, 0.0) >= min_score:
                    suppressed = True
                    break
        if not suppressed:
            kept.append(alert)
    return kept


def alert_embedding(alert: dict[str, Any]) -> npt.NDArray[np.float32]:
    """Build 64-dim feature vector for DBSCAN alert clustering."""
    vec = np.zeros(64, dtype=np.float32)
    vec[0] = _to_float(alert.get("threat_score")) / 100.0
    vec[1] = _hash_ip(str(alert.get("src_ip", ""))) / float(2**32)
    vec[2] = _hash_ip(str(alert.get("dst_ip", ""))) / float(2**32)
    src_port = _to_float(alert.get("src_port"))
    dst_port = _to_float(alert.get("dst_port"))
    vec[3] = (src_port + dst_port) / 65535.0
    techniques = alert.get("mitre_technique_ids", [])
    if isinstance(techniques, list):
        for tech in techniques[:60]:
            idx = 4 + (zlib.crc32(str(tech).encode("utf-8")) % 60)
            vec[idx] = 1.0
    return vec


def cluster_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cluster similar fused alerts into incidents using cosine DBSCAN."""
    if len(alerts) < 2:
        return [
            {**a, "incident_id": None, "cluster_size": 1}
            for a in alerts
        ]

    embeddings = np.asarray([alert_embedding(a) for a in alerts], dtype=np.float32)
    clustering = DBSCAN(eps=0.3, min_samples=2, metric="cosine").fit(embeddings)
    labels = clustering.labels_

    incidents: dict[str, dict[str, Any]] = {}
    for idx, (alert, label) in enumerate(zip(alerts, labels, strict=False)):
        if int(label) == -1:
            incidents[f"single_{idx}"] = {**alert, "incident_id": None, "cluster_size": 1}
        else:
            key = f"cluster_{int(label)}"
            if key not in incidents:
                incidents[key] = {**alert, "incident_id": key, "cluster_size": 1}
            else:
                existing = incidents[key]
                existing["cluster_size"] = int(existing.get("cluster_size", 1)) + 1
                existing["threat_score"] = max(
                    _to_float(existing.get("threat_score")),
                    _to_float(alert.get("threat_score")),
                )
                existing["severity"] = score_to_severity(_to_float(existing["threat_score"]))
                merged_tech = list(
                    dict.fromkeys(
                        list(existing.get("mitre_technique_ids", []))
                        + list(alert.get("mitre_technique_ids", []))
                    )
                )
                existing["mitre_technique_ids"] = merged_tech
    return list(incidents.values())


def fuse_alerts_v2(raw_alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Context-aware weighted fusion with suppression rules, confidence, and DBSCAN clustering."""
    if not raw_alerts:
        return []

    by_flow = group_by_flow(raw_alerts)
    fused: list[dict[str, Any]] = []

    for flow_key, alerts in by_flow.items():
        filtered = apply_suppression(alerts, SUPPRESSION_RULES)
        if not filtered:
            continue

        all_techniques: list[str] = []
        merged_explanation: dict[str, Any] = {}
        for a in filtered:
            techs = a.get("mitre_technique_ids")
            if isinstance(techs, list):
                for t in techs:
                    t_str = str(t)
                    if t_str not in all_techniques:
                        all_techniques.append(t_str)
            expl = a.get("explanation")
            if isinstance(expl, dict):
                merged_explanation.update(expl)

        weights = _select_weights(all_techniques)
        engine_scores: dict[str, float] = {}
        for src in weights:
            field = _SCORE_FIELDS[src]
            engine_scores[src] = max((_to_float(a.get(field)) for a in filtered), default=0.0)

        score = min(100.0, sum(engine_scores[src] * w for src, w in weights.items()))
        threat_score = round(score, 1)

        non_zero = [s for s in engine_scores.values() if s > 0.0]
        if len(non_zero) > 1:
            mean_val = float(np.mean(non_zero))
            std_val = float(np.std(non_zero))
            confidence = max(0.0, min(1.0, 1.0 - (std_val / (mean_val + 1e-6))))
        else:
            confidence = 0.5

        flow_id = filtered[0].get("flow_id", flow_key)
        merged_explanation["fusion_v2"] = {
            "weights": weights,
            "engine_scores": engine_scores,
        }
        fused.append(
            {
                "id": filtered[0].get("id", flow_id),
                "ts": max(str(a.get("ts", "")) for a in filtered),
                "flow_id": flow_id,
                "src_ip": str(filtered[0].get("src_ip", "")),
                "dst_ip": str(filtered[0].get("dst_ip", "")),
                "src_port": filtered[0].get("src_port"),
                "dst_port": filtered[0].get("dst_port"),
                "proto": str(filtered[0].get("proto", "tcp")).lower(),
                "source": "fusion",
                "rule_id": "fusion:v2",
                "rule_name": "Multi-Engine Fusion v2",
                "threat_score": threat_score,
                "confidence": round(confidence, 2),
                "severity": score_to_severity(threat_score),
                "mitre_technique_ids": all_techniques,
                "explanation": merged_explanation,
            }
        )

    return cluster_alerts(fused)
