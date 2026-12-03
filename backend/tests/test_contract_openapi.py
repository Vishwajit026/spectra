from app.main import create_app


def test_openapi_contract_contains_core_paths() -> None:
    app = create_app()
    schema = app.openapi()
    paths = schema.get("paths", {})
    for expected in (
        "/health",
        "/ready",
        "/api/v1/alerts",
        "/api/v1/alerts/stream",
        "/api/v1/assets",
        "/api/v1/rules",
        "/api/v1/rules/{rule_id}/deploy",
        "/api/v1/models",
        "/api/v1/mitre/coverage",
    ):
        assert expected in paths
