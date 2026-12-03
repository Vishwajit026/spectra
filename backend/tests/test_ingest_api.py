from collections.abc import AsyncIterator
from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient

from app.api.deps import get_db
from app.core.config import get_settings
from app.main import app
from app.workers.ingest.flow_writer import parse_eve_messages, parse_zeek_conn
from app.workers.signature.suricata_consumer import process_suricata_alerts


async def _override_db() -> AsyncIterator[AsyncMock]:
    yield AsyncMock()


async def test_ingest_eve_and_zeek() -> None:
    settings = get_settings()
    app.dependency_overrides[get_db] = _override_db
    try:
        transport = ASGITransport(app=app)
        with patch(
            "app.api.v1.ingest.kafka_producer.send_batch", new_callable=AsyncMock
        ) as mock_send:
            mock_send.return_value = 1
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                eve_payload = [
                    {
                        "event_type": "flow",
                        "timestamp": "2024-01-01T00:00:00Z",
                        "src_ip": "10.0.0.1",
                        "dest_ip": "10.0.0.2",
                        "src_port": 1234,
                        "dest_port": 443,
                        "proto": "TCP",
                        "flow": {"packets": 10, "bytes": 1200},
                    }
                ]
                res = await client.post(
                    "/api/v1/ingest/eve",
                    json=eve_payload,
                    headers={"X-API-Key": settings.api_key},
                )
                assert res.status_code == 202
                assert res.json() == {"accepted": 1}

                zeek_res = await client.post(
                    "/api/v1/ingest/zeek/conn",
                    json=[
                        {
                            "ts": 1704067200,
                            "id.orig_h": "10.0.0.1",
                            "id.resp_h": "10.0.0.2",
                            "proto": "tcp",
                        }
                    ],
                    headers={"X-API-Key": settings.api_key},
                )
                assert zeek_res.status_code == 202
                assert zeek_res.json() == {"accepted": 1, "topic": "zeek.conn"}

                unauth = await client.post("/api/v1/ingest/eve", json=eve_payload)
                assert unauth.status_code == 401
                assert unauth.json()["title"] == "Unauthorized"
    finally:
        app.dependency_overrides.clear()


def test_worker_parsers_and_suricata_consumer() -> None:
    eve_msgs: list[dict[str, object]] = [
        {
            "event_type": "flow",
            "timestamp": "2024-01-01T00:00:00Z",
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
            "src_port": 1234,
            "dest_port": 443,
            "proto": "TCP",
            "flow": {"packets": 10, "bytes": 1200},
        },
        {
            "event_type": "alert",
            "timestamp": "2024-01-01T00:00:01Z",
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
            "src_port": 1234,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature_id": 1000001,
                "signature": "ET MALWARE Test",
                "category": "Malware",
                "severity": 1,
                "metadata": {"mitre_technique_id": ["T1071"]},
            },
        },
    ]
    flows, alerts = parse_eve_messages(eve_msgs)
    assert len(flows) == 1
    assert len(alerts) == 1

    zeek_flows = parse_zeek_conn(
        [
            {
                "ts": 1704067200.0,
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 50000,
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "orig_pkts": 5,
                "resp_pkts": 4,
                "orig_ip_bytes": 400,
                "resp_ip_bytes": 800,
                "service": "ssl",
            }
        ]
    )
    assert len(zeek_flows) == 1
    assert zeek_flows[0]["packets"] == 9

    with patch(
        "app.workers.signature.suricata_consumer.kafka_producer.send_batch_sync"
    ) as mock_sync:
        count = process_suricata_alerts(eve_msgs)
        assert count == 1
        mock_sync.assert_called_once()
