from __future__ import annotations

from pathlib import Path
from typing import Any

import boto3

from app.core.config import get_settings
from app.core.logging import get_logger
from app.workers.celery_app import celery_app
from app.workers.graph.model_loader import reset_model_cache as reset_graph_cache
from app.workers.supervised.model_loader import reset_model_cache as reset_supervised_cache
from app.workers.unsupervised.model_loader import reset_model_cache as reset_unsupervised_cache

logger = get_logger(__name__)


def _format_endpoint_url(endpoint: str, secure: bool) -> str:
    if endpoint.startswith("http://") or endpoint.startswith("https://"):
        return endpoint
    scheme = "https" if secure else "http"
    return f"{scheme}://{endpoint}"


def sync_models(
    local_dir: Path = Path("/models"),
    bucket: str = "models",
    s3_client: Any | None = None,
) -> list[Path]:
    """Download model artifacts from MinIO 'models' bucket to local worker directory."""
    settings = get_settings()
    client = s3_client or boto3.client(
        "s3",
        endpoint_url=_format_endpoint_url(settings.minio_endpoint, settings.minio_secure),
        aws_access_key_id=settings.minio_access_key,
        aws_secret_access_key=settings.minio_secret_key,
    )

    local_dir.mkdir(parents=True, exist_ok=True)
    downloaded: list[Path] = []
    response = client.list_objects_v2(Bucket=bucket, Prefix="")
    contents = response.get("Contents", []) if isinstance(response, dict) else []

    for obj in contents:
        key = str(obj.get("Key", ""))
        if not key or key.endswith("/"):
            continue
        dest = local_dir / key
        dest.parent.mkdir(parents=True, exist_ok=True)
        client.download_file(bucket, key, str(dest))
        downloaded.append(dest)
        logger.info("synced_model_artifact", bucket=bucket, key=key, dest=str(dest))

    return downloaded


def reload_all_models(
    local_dir: Path = Path("/models"),
    s3_client: Any | None = None,
) -> int:
    """Sync artifacts from MinIO and clear in-process model caches for hot-reload."""
    downloaded = sync_models(local_dir=local_dir, s3_client=s3_client)
    reset_supervised_cache()
    reset_unsupervised_cache()
    reset_graph_cache()
    logger.info("models_hot_reloaded", count=len(downloaded))
    return len(downloaded)


@celery_app.task(
    name="app.workers.model_sync.reload_models_task",
    queue="fusion",
)  # type: ignore[untyped-decorator]
def reload_models_task() -> int:
    """Celery task to sync and hot-reload detection models."""
    return reload_all_models()


if __name__ == "__main__":
    sync_models()
