from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import Any

from app.schemas.alert import AlertRead, AlertSearchResponse, AlertStatusUpdate
from app.schemas.asset import AssetDetail, AssetRead, AssetSearchResponse
from app.schemas.flow import FlowRead, FlowSearchResponse
from app.schemas.mitre import CoverageCell, CoverageMatrix, Tactic, Technique
from app.schemas.model import ModelPerformance
from app.schemas.rule import RuleCreate, RuleRead, RuleUpdate

_PROFILES: list[tuple[str, str, str, str, list[str], float, int]] = [
    ("suricata", "2001", "ET MALWARE Cobalt Strike Beacon", "critical", ["T1071"], 94.0, 443),
    ("supervised", "ml:sup:1.2", "Supervised ML (lateral_movement)", "high", ["T1021"], 84.5, 445),
    ("unsupervised", "ml:unsup:1.0", "Anomaly Detection (AE + IF)", "medium", ["T1595"], 62.0, 22),
    (
        "graph",
        "ml:graph:gnn",
        "Graph Neural Network (Lateral)",
        "high",
        ["T1021", "T1046"],
        79.0,
        3389,
    ),
    ("fusion", "fusion:v2", "Multi-Engine Fusion v2", "critical", ["T1071", "T1041"], 91.2, 443),
    ("fusion", "fusion:v2", "SSH Brute Force Burst", "high", ["T1110"], 76.0, 22),
]


class LocalDemoStore:
    """Thread-safe deterministic in-memory store for running Spectra without Docker."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._rng = random.Random(42)
        self.alerts: list[dict[str, Any]] = []
        self.flows: list[dict[str, Any]] = []
        self.assets: dict[str, dict[str, Any]] = {}
        self.models: list[dict[str, Any]] = []
        self.rules: dict[str, dict[str, Any]] = {}
        self._next_alert_id = 1
        self._seed()

    def _seed(self) -> None:
        now = datetime.now(UTC)
        internal_ips = [f"10.0.1.{i}" for i in range(10, 25)]
        external_ips = [f"198.51.100.{i}" for i in range(1, 12)]

        for idx, ip in enumerate(internal_ips + external_ips):
            is_ext = ip in external_ips
            score = round(
                self._rng.uniform(55.0, 95.0) if idx % 4 == 0 else self._rng.uniform(5.0, 45.0), 1
            )
            self.assets[ip] = {
                "ip": ip,
                "first_seen": (now - timedelta(days=14)).isoformat(),
                "last_seen": (now - timedelta(minutes=idx * 3)).isoformat(),
                "hostname": f"ext-host-{idx}.example"
                if is_ext
                else f"corp-node-{idx:02d}.internal",
                "mac": None if is_ext else f"00:1a:2b:3c:4d:{idx:02x}",
                "os": "Linux" if idx % 2 == 0 else "Windows Server 2022",
                "asset_type": "external"
                if is_ext
                else ("server" if idx % 3 == 0 else "workstation"),
                "criticality": 5 if idx % 4 == 0 else 3,
                "tags": ["critical-asset"] if idx % 4 == 0 else ["monitored"],
                "avg_daily_connections": round(self._rng.uniform(120, 4800), 1),
                "avg_daily_bytes": round(self._rng.uniform(5e6, 8e8), 1),
                "common_ports": [22, 443, 445],
                "common_protocols": ["tcp", "udp"],
                "threat_score": score,
                "is_malicious": score >= 70.0,
                "intel_sources": ["AlienVault OTX", "AbuseIPDB"] if score >= 70.0 else [],
            }

        for i in range(250):
            ts = now - timedelta(seconds=(250 - i) * 45)
            src_ip = self._rng.choice(internal_ips)
            dst_ip = self._rng.choice(external_ips if i % 2 == 0 else internal_ips)
            source, rule_id, rule_name, severity, techs, score, dst_port = _PROFILES[
                i % len(_PROFILES)
            ]
            self.alerts.append(
                {
                    "id": self._next_alert_id,
                    "ts": ts.isoformat(),
                    "flow_id": 1000 + i,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": 49152 + (i % 1000),
                    "dst_port": dst_port,
                    "proto": "tcp",
                    "source": source,
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "threat_score": round(
                        min(100.0, max(10.0, score + self._rng.uniform(-4, 4))), 1
                    ),
                    "confidence": round(self._rng.uniform(0.75, 0.98), 2),
                    "severity": severity,
                    "mitre_tactic_ids": [],
                    "mitre_technique_ids": list(techs),
                    "explanation": {
                        "enrichment": {
                            "geoip": {
                                "src": {
                                    "country": "LOCAL",
                                    "city": "Internal",
                                    "lat": 0.0,
                                    "lon": 0.0,
                                },
                                "dst": {
                                    "country": "US",
                                    "city": "Ashburn",
                                    "lat": 39.04,
                                    "lon": -77.48,
                                },
                            },
                            "asn": {
                                "src": {"asn": 0, "org": "Private Network"},
                                "dst": {"asn": 15169, "org": "Cloud / External ASN"},
                            },
                            "ja3": {
                                "ja3": "51c64c77e60f3980eea90869b68c58a8",
                                "malicious": severity == "critical",
                                "malware_family": "Cobalt Strike"
                                if severity == "critical"
                                else None,
                            },
                            "threat_intel": {"otx_lookup": {"pulses": 4}}
                            if severity == "critical"
                            else {},
                            "mitre_inferred": list(techs),
                        }
                    },
                    "status": "new",
                    "assignee": None,
                    "notes": None,
                }
            )
            self._next_alert_id += 1

        self.alerts.reverse()

        for i in range(400):
            ts = now - timedelta(seconds=(400 - i) * 15)
            self.flows.append(
                {
                    "id": 1000 + i,
                    "ts": ts.isoformat(),
                    "src_ip": self._rng.choice(internal_ips),
                    "src_port": 50000 + i,
                    "dst_ip": self._rng.choice(external_ips),
                    "dst_port": self._rng.choice([22, 53, 80, 443, 445, 3389]),
                    "proto": self._rng.choice(["tcp", "udp"]),
                    "packets": self._rng.randint(5, 450),
                    "bytes": self._rng.randint(512, 250_000),
                    "duration": round(self._rng.uniform(0.05, 8.5), 3),
                    "service": "ssl",
                    "conn_state": "SF",
                    "ja3": "51c64c77e60f3980eea90869b68c58a8",
                    "sni": "cdn-update.example",
                    "threat_score": round(self._rng.uniform(5.0, 92.0), 1),
                    "anomaly_score": round(self._rng.uniform(0.05, 0.95), 2),
                }
            )
        self.flows.reverse()

        self.models = [
            {
                "model_name": "supervised_xgb",
                "model_version": "1.2.0",
                "precision": 0.94,
                "recall": 0.91,
                "f1": 0.925,
                "auc_roc": 0.97,
                "auc_pr": 0.95,
                "false_positives_per_day": 4.2,
                "feature_drift_js": 0.04,
                "prediction_drift_ks": 0.03,
                "f1_history": [0.89, 0.90, 0.91, 0.915, 0.92, 0.925],
            },
            {
                "model_name": "unsupervised_ae_if",
                "model_version": "1.0.4",
                "precision": 0.86,
                "recall": 0.88,
                "f1": 0.87,
                "auc_roc": 0.92,
                "auc_pr": 0.89,
                "false_positives_per_day": 11.5,
                "feature_drift_js": 0.06,
                "prediction_drift_ks": 0.05,
                "f1_history": [0.83, 0.84, 0.85, 0.86, 0.865, 0.87],
            },
            {
                "model_name": "graph_gnn",
                "model_version": "0.9.2",
                "precision": 0.89,
                "recall": 0.85,
                "f1": 0.87,
                "auc_roc": 0.93,
                "auc_pr": 0.90,
                "false_positives_per_day": 6.8,
                "feature_drift_js": 0.03,
                "prediction_drift_ks": 0.04,
                "f1_history": [0.81, 0.83, 0.84, 0.85, 0.86, 0.87],
            },
        ]

        sample_rules = [
            (
                "2001",
                "ET MALWARE Cobalt Strike Beacon",
                "critical",
                ["T1071"],
                (
                    'alert tcp any any -> any 443 (msg:"ET MALWARE Cobalt Strike Beacon"; '
                    "sid:2001; rev:1;)"
                ),
            ),
            (
                "2002",
                "ET SCAN SMB Lateral Movement",
                "high",
                ["T1021"],
                'alert tcp any any -> any 445 (msg:"ET SCAN SMB Lateral"; sid:2002; rev:1;)',
            ),
            (
                "2003",
                "ET SCAN SSH Brute Force",
                "medium",
                ["T1110"],
                'alert tcp any any -> any 22 (msg:"ET SCAN SSH Brute Force"; sid:2003; rev:1;)',
            ),
        ]
        for rid, name, sev, techs, text in sample_rules:
            self.rules[rid] = {
                "id": rid,
                "name": name,
                "source": "suricata",
                "rule_text": text,
                "compiled": True,
                "enabled": True,
                "severity": sev,
                "mitre_technique_ids": techs,
                "description": f"Built-in demo rule for {name}",
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "created_by": "system",
                "last_tested_at": now.isoformat(),
                "last_test_passed": True,
            }

    def list_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        source: str | None = None,
        severity: str | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        status: str | None = None,
    ) -> AlertSearchResponse:
        with self._lock:
            filtered = [
                a
                for a in self.alerts
                if (source is None or a["source"] == source)
                and (severity is None or a["severity"] == severity)
                and (src_ip is None or a["src_ip"] == src_ip)
                and (dst_ip is None or a["dst_ip"] == dst_ip)
                and (status is None or a["status"] == status)
            ]
            page = filtered[offset : offset + limit]
            return AlertSearchResponse(
                items=[AlertRead.model_validate(item) for item in page],
                total=len(filtered),
                limit=limit,
                offset=offset,
            )

    def get_alert(self, alert_id: int) -> AlertRead | None:
        with self._lock:
            found = next((a for a in self.alerts if a["id"] == alert_id), None)
            return AlertRead.model_validate(found) if found else None

    def update_alert_status(self, alert_id: int, payload: AlertStatusUpdate) -> AlertRead | None:
        with self._lock:
            found = next((a for a in self.alerts if a["id"] == alert_id), None)
            if found is None:
                return None
            found["status"] = payload.status
            if payload.assignee is not None:
                found["assignee"] = payload.assignee
            if payload.notes is not None:
                found["notes"] = payload.notes
            return AlertRead.model_validate(found)

    def timeline_stats(self) -> list[dict[str, object]]:
        with self._lock:
            return [{"bucket": datetime.now(UTC).isoformat(), "count": len(self.alerts)}]

    def next_live_event(self) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Generate a fresh simulated live alert, asset update, and model metric for SSE."""
        with self._lock:
            src_ip = self._rng.choice(list(self.assets.keys()))
            dst_ip = self._rng.choice(list(self.assets.keys()))
            source, rule_id, rule_name, severity, techs, score, dst_port = _PROFILES[
                self._next_alert_id % len(_PROFILES)
            ]
            now = datetime.now(UTC).isoformat()
            alert = {
                "id": self._next_alert_id,
                "ts": now,
                "flow_id": 5000 + self._next_alert_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": 54000 + (self._next_alert_id % 500),
                "dst_port": dst_port,
                "proto": "tcp",
                "source": source,
                "rule_id": rule_id,
                "rule_name": rule_name,
                "threat_score": round(min(100.0, score + self._rng.uniform(-3, 3)), 1),
                "confidence": 0.93,
                "severity": severity,
                "mitre_tactic_ids": [],
                "mitre_technique_ids": list(techs),
                "explanation": {"demo_live": True},
                "status": "new",
                "assignee": None,
                "notes": None,
            }
            self._next_alert_id += 1
            self.alerts.insert(0, alert)
            if len(self.alerts) > 1000:
                self.alerts.pop()

            asset = self.assets[src_ip]
            asset["last_seen"] = now
            asset["threat_score"] = round(min(100.0, float(asset["threat_score"]) + 1.5), 1)
            asset["is_malicious"] = asset["threat_score"] >= 70.0

            model = self.models[0]
            new_f1 = round(
                min(0.99, max(0.85, float(model["f1"]) + self._rng.uniform(-0.005, 0.005))), 4
            )
            model["f1"] = new_f1
            model["f1_history"] = (list(model["f1_history"]) + [new_f1])[-30:]
            metric_evt = {
                "model_name": model["model_name"],
                "ts": now,
                "f1": new_f1,
                "false_positives_per_day": model["false_positives_per_day"],
                "feature_drift_js": model["feature_drift_js"],
            }
            return alert, dict(asset), metric_evt

    def list_assets(self, limit: int = 50, offset: int = 0) -> AssetSearchResponse:
        with self._lock:
            all_assets = list(self.assets.values())
            page = all_assets[offset : offset + limit]
            return AssetSearchResponse(
                items=[AssetRead.model_validate(a) for a in page],
                total=len(all_assets),
                limit=limit,
                offset=offset,
            )

    def get_asset(self, ip: str) -> AssetDetail | None:
        with self._lock:
            asset = self.assets.get(ip)
            if asset is None:
                return None
            recent = [a for a in self.alerts if a["src_ip"] == ip or a["dst_ip"] == ip]
            return AssetDetail(
                **AssetRead.model_validate(asset).model_dump(),
                alert_count=len(recent),
                recent_alerts=[AlertRead.model_validate(a) for a in recent[:10]],
            )

    def list_flows(self, limit: int = 50, offset: int = 0) -> FlowSearchResponse:
        with self._lock:
            page = self.flows[offset : offset + limit]
            return FlowSearchResponse(
                items=[FlowRead.model_validate(f) for f in page],
                total=len(self.flows),
                limit=limit,
                offset=offset,
            )

    def list_models(self) -> list[ModelPerformance]:
        with self._lock:
            return [ModelPerformance.model_validate(m) for m in self.models]

    def get_model(self, name: str) -> ModelPerformance | None:
        with self._lock:
            found = next((m for m in self.models if m["model_name"] == name), None)
            return ModelPerformance.model_validate(found) if found else None

    def list_rules(self) -> list[RuleRead]:
        with self._lock:
            return [RuleRead.model_validate(r) for r in self.rules.values()]

    def get_rule(self, rule_id: str) -> RuleRead | None:
        with self._lock:
            r = self.rules.get(rule_id)
            return RuleRead.model_validate(r) if r else None

    def create_rule(self, payload: RuleCreate) -> RuleRead:
        with self._lock:
            now = datetime.now(UTC).isoformat()
            item = {
                "id": payload.id,
                "name": payload.name,
                "source": payload.source,
                "rule_text": payload.rule_text,
                "compiled": True,
                "enabled": payload.enabled,
                "severity": payload.severity,
                "mitre_technique_ids": payload.mitre_technique_ids,
                "description": payload.description,
                "created_at": now,
                "updated_at": now,
                "created_by": payload.created_by,
                "last_tested_at": None,
                "last_test_passed": None,
            }
            self.rules[payload.id] = item
            return RuleRead.model_validate(item)

    def update_rule(self, rule_id: str, payload: RuleUpdate) -> RuleRead | None:
        with self._lock:
            item = self.rules.get(rule_id)
            if item is None:
                return None
            for k, v in payload.model_dump(exclude_none=True).items():
                item[k] = v
            item["updated_at"] = datetime.now(UTC).isoformat()
            return RuleRead.model_validate(item)

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            return self.rules.pop(rule_id, None) is not None

    def mitre_coverage(self, tactics: list[Tactic], catalog: list[Technique]) -> CoverageMatrix:
        with self._lock:
            counts: dict[str, int] = {}
            for a in self.alerts:
                for t in a["mitre_technique_ids"]:
                    counts[t] = counts.get(t, 0) + 1
            rule_counts: dict[str, int] = {}
            for r in self.rules.values():
                for t in r["mitre_technique_ids"]:
                    rule_counts[t] = rule_counts.get(t, 0) + 1
            cells = [
                CoverageCell(
                    technique_id=tech.id,
                    tactic_id=tech.tactic,
                    coverage=round(
                        min(
                            1.0,
                            (counts.get(tech.id, 0) * 0.05) + (rule_counts.get(tech.id, 0) * 0.3),
                        ),
                        2,
                    ),
                    alert_count=counts.get(tech.id, 0),
                    rule_count=rule_counts.get(tech.id, 0),
                )
                for tech in catalog
            ]
            return CoverageMatrix(tactics=tactics, cells=cells)


demo_store = LocalDemoStore()
