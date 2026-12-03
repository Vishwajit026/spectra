from __future__ import annotations

from typing import Any

_PORT_TO_MITRE: dict[int, str] = {
    22: "T1021.004",
    3389: "T1021.001",
    445: "T1021.002",
    1433: "T1190",
    53: "T1071.004",
    80: "T1071.001",
    443: "T1071.001",
}


async def infer_mitre_techniques(alert: dict[str, Any]) -> list[str]:
    """Infer additional MITRE ATT&CK technique IDs from ports, protocol, and anomalies."""
    raw_techs = alert.get("mitre_technique_ids")
    inferred: set[str] = {str(t) for t in raw_techs} if isinstance(raw_techs, list) else set()

    for port_key in ("src_port", "dst_port"):
        port_val = alert.get(port_key)
        if isinstance(port_val, int) and port_val in _PORT_TO_MITRE:
            inferred.add(_PORT_TO_MITRE[port_val])

    if str(alert.get("proto", "")).lower() == "icmp":
        inferred.add("T1046")

    expl = alert.get("explanation")
    if isinstance(expl, dict):
        unsup = expl.get("unsupervised")
        if isinstance(unsup, dict):
            pct = unsup.get("percentile", 0)
            if isinstance(pct, (int, float)) and float(pct) > 95.0:
                inferred.add("T1595.001")

    return sorted(inferred)
