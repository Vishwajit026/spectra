import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from kafka import KafkaAdminClient
from redis.asyncio import Redis
from scalar_fastapi import get_scalar_api_reference
from sqlalchemy import text
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1.router import v1_router
from app.core.config import get_settings
from app.core.database import close_db, engine, init_db
from app.core.logging import configure_logging, get_logger
from app.schemas.common import ProblemDetail
from app.services.kafka_producer import kafka_producer

__version__ = "0.1.0"
logger = get_logger(__name__)


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Attach a unique X-Request-ID header and structlog contextvar per request."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            request_id=request_id,
            service="spectra-backend",
            method=request.method,
            path=request.url.path,
            client_ip=request.client.host if request.client else "unknown",
        )
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


class LoggingMiddleware(BaseHTTPMiddleware):
    """Emit structured JSON request completion logs."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.info(
            "http_request",
            status_code=response.status_code,
            duration_ms=duration_ms,
        )
        return response


async def _check_db() -> bool:
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


async def _check_redis() -> bool:
    settings = get_settings()
    client = Redis.from_url(settings.redis_url, socket_connect_timeout=1.0)
    try:
        pong = await client.ping()
        return bool(pong)
    except Exception:
        return False
    finally:
        await client.aclose()


async def _check_kafka() -> bool:
    settings = get_settings()

    def _ping() -> bool:
        try:
            admin = KafkaAdminClient(
                bootstrap_servers=settings.kafka_bootstrap_servers,
                request_timeout_ms=1500,
            )
            admin.close()
            return True
        except Exception:
            return False

    return await asyncio.to_thread(_ping)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database hypertables on startup and dispose pools on shutdown."""
    settings = get_settings()
    configure_logging(settings.log_level)
    try:
        await init_db()
    except Exception as exc:
        logger.warning("init_db_deferred", error=str(exc))
    yield
    kafka_producer.close()
    await close_db()


def _problem_response(
    request: Request,
    status_code: int,
    title: str,
    detail: str,
) -> JSONResponse:
    req_id = getattr(request.state, "request_id", None)
    problem = ProblemDetail(
        title=title,
        status=status_code,
        detail=detail,
        instance=str(request.url.path),
        request_id=req_id,
    )
    return JSONResponse(status_code=status_code, content=problem.model_dump())


def create_app() -> FastAPI:
    """Create and configure the Spectra FastAPI application."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="Spectra Network Threat Intelligence Dashboard API",
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    @application.get("/docs", include_in_schema=False)
    async def scalar_docs() -> HTMLResponse:
        return get_scalar_api_reference(
            openapi_url="/openapi.json",
            title=f"{settings.app_name} API",
        )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(LoggingMiddleware)
    application.add_middleware(RequestIDMiddleware)

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        titles = {
            400: "Bad Request",
            401: "Unauthorized",
            404: "Not Found",
            429: "Too Many Requests",
        }
        return _problem_response(
            request,
            exc.status_code,
            titles.get(exc.status_code, "HTTP Error"),
            str(exc.detail),
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error("unhandled_exception", error=str(exc))
        return _problem_response(
            request,
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            "An unexpected internal error occurred.",
        )

    @application.get("/health", tags=["health"], summary="Liveness and dependency status")
    async def health() -> dict[str, object]:
        """Return application health and dependency connectivity checks."""
        db_ok, redis_ok, kafka_ok = await asyncio.gather(
            _check_db(), _check_redis(), _check_kafka()
        )
        return {
            "status": "ok",
            "version": __version__,
            "checks": {
                "db": db_ok,
                "redis": redis_ok,
                "kafka": kafka_ok,
            },
        }

    @application.get("/ready", tags=["health"], summary="Readiness probe")
    async def ready() -> JSONResponse:
        """Return 200 when DB, Redis, and Kafka are reachable; else 503."""
        db_ok, redis_ok, kafka_ok = await asyncio.gather(
            _check_db(), _check_redis(), _check_kafka()
        )
        checks = {"db": db_ok, "redis": redis_ok, "kafka": kafka_ok}
        all_ok = db_ok and redis_ok and kafka_ok
        code = status.HTTP_200_OK if all_ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=code,
            content={"ready": all_ok, "checks": checks},
        )

    application.include_router(v1_router, prefix="/api/v1")
    return application


app = create_app()
