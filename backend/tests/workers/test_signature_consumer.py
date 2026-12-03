from unittest.mock import patch

from app.workers.signature.suricata_consumer import process_suricata_eve
from app.workers.signature.zeek_consumer import process_zeek_notice


def test_process_suricata_eve_parses_alerts() -> None:
    events = [
        {
            "event_type": "flow",
            "timestamp": "2026-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
        },
        {
            "event_type": "alert",
            "timestamp": "2026-01-01T00:00:01Z",
            "flow_id": 101,
            "src_ip": "10.0.0.5",
            "dest_ip": "10.0.0.10",
            "src_port": 54321,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature_id": 2001,
                "signature": "ET MALWARE C2 Beacon",
                "category": "Malware",
                "severity": 1,
                "metadata": {"mitre_technique_id": ["T1071.001"]},
            },
        },
    ]

    with patch(
        "app.workers.signature.suricata_consumer.kafka_producer.send_batch_sync"
    ) as mock_send:
        count = process_suricata_eve(events)

    assert count == 1
    mock_send.assert_called_once()
    topic, payload = mock_send.call_args.args
    assert topic == "alerts.raw"
    assert payload[0]["flow_id"] == 101
    assert payload[0]["signature_score"] == 90.0
    assert payload[0]["severity"] == "critical"
    assert payload[0]["mitre_technique_ids"] == ["T1071.001"]


def test_process_zeek_notice_filters_and_emits() -> None:
    notices = [
        {
            "note": "Scan::Port_Scan",
            "ts": 1700000000,
            "id.orig_h": "10.0.0.1",
            "id.resp_h": "10.0.0.2",
        },
        {
            "note": "DNS::Tunneling",
            "ts": "2026-01-01T00:05:00Z",
            "uid": "zeek-42",
            "id.orig_h": "10.0.0.9",
            "id.resp_h": "8.8.8.8",
            "id.orig_p": 51234,
            "id.resp_p": 53,
            "proto": "udp",
            "msg": "High entropy DNS query",
            "sub": "sub.example.com",
        },
    ]

    with patch("app.workers.signature.zeek_consumer.kafka_producer.send_batch_sync") as mock_send:
        count = process_zeek_notice(notices)

    assert count == 1
    topic, payload = mock_send.call_args.args
    assert topic == "alerts.raw"
    assert payload[0]["rule_id"] == "zeek:DNS::Tunneling"
    assert payload[0]["signature_score"] == 60.0
    assert payload[0]["severity"] == "medium"
