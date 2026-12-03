from app.workers.fusion.fusion_v2 import apply_suppression, cluster_alerts, fuse_alerts_v2


def test_fusion_v2_dynamic_weights_for_lateral_movement() -> None:
    alerts = [
        {
            "ts": "2026-01-01T00:00:00Z",
            "flow_id": 10,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "proto": "tcp",
            "source": "graph",
            "graph_score": 100.0,
            "mitre_technique_ids": ["T1021"],
        }
    ]
    fused = fuse_alerts_v2(alerts)
    assert len(fused) == 1
    # T1021 graph weight is 0.3 -> 100 * 0.3 = 30.0
    assert fused[0]["threat_score"] == 30.0


def test_fusion_v2_suppression_rule() -> None:
    alerts = [
        {
            "flow_id": 20,
            "source": "suricata",
            "rule_id": "1000001",
            "signature_score": 60.0,
        },
        {
            "flow_id": 20,
            "source": "supervised",
            "rule_id": "ml:supervised:1.0",
            "supervised_score": 85.0,
        },
    ]
    kept = apply_suppression(alerts)
    assert len(kept) == 1
    assert kept[0]["source"] == "supervised"


def test_fusion_v2_dbscan_clustering() -> None:
    similar = [
        {
            "id": i,
            "threat_score": 80.0,
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.9",
            "src_port": 50000,
            "dst_port": 445,
            "mitre_technique_ids": ["T1021.002"],
        }
        for i in range(5)
    ]
    clustered = cluster_alerts(similar)
    assert len(clustered) == 1
    assert clustered[0]["cluster_size"] == 5
    assert clustered[0]["incident_id"] == "cluster_0"
