from fastapi import APIRouter

from app.api.v1.alerts import alerts_router
from app.api.v1.assets import assets_router
from app.api.v1.flows import flows_router
from app.api.v1.ingest import ingest_router
from app.api.v1.mitre import mitre_router
from app.api.v1.models import models_router
from app.api.v1.rules import rules_router

v1_router = APIRouter()
v1_router.include_router(alerts_router, prefix="/alerts", tags=["alerts"])
v1_router.include_router(assets_router, prefix="/assets", tags=["assets"])
v1_router.include_router(flows_router, prefix="/flows", tags=["flows"])
v1_router.include_router(models_router, prefix="/models", tags=["models"])
v1_router.include_router(rules_router, prefix="/rules", tags=["rules"])
v1_router.include_router(mitre_router, prefix="/mitre", tags=["mitre"])
v1_router.include_router(ingest_router, prefix="/ingest", tags=["ingest"])


@v1_router.get("/health", tags=["health"], summary="API v1 health check")
async def api_v1_health() -> dict[str, str]:
    """Return API v1 readiness status."""
    return {"status": "ok", "version": "v1"}
