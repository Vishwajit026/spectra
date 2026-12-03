from unittest.mock import patch

from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.core.demo_store import demo_store
from app.main import app


async def test_local_demo_mode_endpoints_and_live_event() -> None:
    demo_settings = Settings(local_demo_mode=True, api_key="test")
    with (
        patch("app.api.v1.alerts.get_settings", return_value=demo_settings),
        patch("app.api.v1.assets.get_settings", return_value=demo_settings),
        patch("app.api.v1.flows.get_settings", return_value=demo_settings),
        patch("app.api.v1.mitre.get_settings", return_value=demo_settings),
        patch("app.api.v1.models.get_settings", return_value=demo_settings),
        patch("app.api.v1.rules.get_settings", return_value=demo_settings),
    ):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            headers = {"X-API-Key": "test"}

            r_alerts = await client.get("/api/v1/alerts?limit=5")
            assert r_alerts.status_code == 200
            first_id = r_alerts.json()["items"][0]["id"]

            assert (await client.get(f"/api/v1/alerts/{first_id}")).status_code == 200
            assert (await client.get("/api/v1/alerts/999999")).status_code == 404
            stats_url = (
                "/api/v1/alerts/stats/timeline"
                "?ts_from=2026-01-01T00:00:00Z&ts_to=2026-01-02T00:00:00Z"
            )
            assert (await client.get(stats_url)).status_code == 200
            assert (
                await client.patch(
                    f"/api/v1/alerts/{first_id}/status",
                    headers=headers,
                    json={"status": "ack", "assignee": "analyst", "notes": "ok"},
                )
            ).status_code == 200

            r_assets = await client.get("/api/v1/assets?limit=5")
            assert r_assets.status_code == 200
            ip = r_assets.json()["items"][0]["ip"]
            assert (await client.get(f"/api/v1/assets/{ip}")).status_code == 200
            assert (await client.get("/api/v1/assets/203.0.113.250")).status_code == 404

            assert (await client.get("/api/v1/flows?limit=5")).status_code == 200
            assert (await client.get("/api/v1/mitre/coverage")).status_code == 200
            assert (await client.get("/api/v1/models")).status_code == 200
            assert (await client.get("/api/v1/models/supervised_xgb")).status_code == 200
            assert (await client.get("/api/v1/models/missing")).status_code == 404

            assert (await client.get("/api/v1/rules")).status_code == 200
            assert (await client.get("/api/v1/rules/2001")).status_code == 200
            assert (await client.get("/api/v1/rules/missing")).status_code == 404
            assert (
                await client.post(
                    "/api/v1/rules",
                    headers=headers,
                    json={
                        "id": "demo-custom-1",
                        "name": "Demo Custom",
                        "source": "suricata",
                        "rule_text": 'alert tcp any any -> any any (msg:"x"; sid:9001;)',
                    },
                )
            ).status_code == 201
            assert (
                await client.patch(
                    "/api/v1/rules/demo-custom-1",
                    headers=headers,
                    json={"enabled": False},
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/api/v1/rules/demo-custom-1/deploy",
                    headers=headers,
                    json=["all"],
                )
            ).status_code == 200
            assert demo_store.delete_rule("demo-custom-1") is True

    alert_evt, asset_evt, metric_evt = demo_store.next_live_event()
    assert alert_evt["id"] > 0
    assert "threat_score" in asset_evt
    assert metric_evt["model_name"] == "supervised_xgb"
