from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "Spectra"
    app_version: str = "0.1.0"
    app_env: str = "development"
    log_level: str = "INFO"
    local_demo_mode: bool = Field(default=False, validation_alias="LOCAL_DEMO_MODE")

    # PostgreSQL / TimescaleDB
    postgres_host: str = Field(default="timescaledb", validation_alias="POSTGRES_HOST")
    postgres_port: int = Field(default=5432, validation_alias="POSTGRES_PORT")
    postgres_db: str = Field(default="spectra", validation_alias="POSTGRES_DB")
    postgres_user: str = Field(default="postgres", validation_alias="POSTGRES_USER")
    postgres_password: str = Field(default="spectra_dev_pg", validation_alias="POSTGRES_PASSWORD")

    # Redis
    redis_host: str = Field(default="redis", validation_alias="REDIS_HOST")
    redis_port: int = Field(default=6379, validation_alias="REDIS_PORT")
    redis_password: str = Field(default="", validation_alias="REDIS_PASSWORD")
    redis_db: int = Field(default=0, validation_alias="REDIS_DB")

    # Kafka
    kafka_bootstrap_servers_raw: str = Field(
        default="kafka:29092", validation_alias="KAFKA_BOOTSTRAP_SERVERS"
    )
    kafka_consumer_group: str = Field(
        default="spectra-workers", validation_alias="KAFKA_CONSUMER_GROUP"
    )

    # Elasticsearch
    elasticsearch_url: str = Field(
        default="http://elasticsearch:9200", validation_alias="ELASTICSEARCH_URL"
    )
    elasticsearch_username: str = Field(default="", validation_alias="ELASTICSEARCH_USERNAME")
    elasticsearch_password: str = Field(default="", validation_alias="ELASTICSEARCH_PASSWORD")

    # Kuzu
    kuzu_url: str = Field(default="http://kuzu:8000", validation_alias="KUZU_URL")

    # MinIO
    minio_endpoint: str = Field(default="minio:9000", validation_alias="MINIO_ENDPOINT")
    minio_access_key: str = Field(default="minioadmin", validation_alias="MINIO_ACCESS_KEY")
    minio_secret_key: str = Field(default="minioadmin", validation_alias="MINIO_SECRET_KEY")
    minio_secure: bool = Field(default=False, validation_alias="MINIO_SECURE")

    # Security
    secret_key: str = Field(default="dev-secret-key", validation_alias="SECRET_KEY")
    api_key: str = Field(default="test", validation_alias="API_KEY")
    access_token_expire_minutes: int = Field(
        default=60, validation_alias="ACCESS_TOKEN_EXPIRE_MINUTES"
    )

    # Ingestion & TimescaleDB lifecycle
    ingest_batch_size: int = Field(default=500, validation_alias="INGEST_BATCH_SIZE")
    ingest_flush_interval_ms: int = Field(
        default=1000, validation_alias="INGEST_FLUSH_INTERVAL_MS"
    )
    compression_after_days: int = Field(default=7, validation_alias="COMPRESSION_AFTER_DAYS")
    retention_days: int = Field(default=90, validation_alias="RETENTION_DAYS")

    cors_origins: list[str] = ["http://localhost:3000"]

    @property
    def database_url(self) -> str:
        """Return async SQLAlchemy database URL."""
        return (
            f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def redis_url(self) -> str:
        """Return Redis connection URL."""
        if self.redis_password:
            return f"redis://:{self.redis_password}@{self.redis_host}:{self.redis_port}/{self.redis_db}"
        return f"redis://{self.redis_host}:{self.redis_port}/{self.redis_db}"

    @property
    def kafka_bootstrap_servers(self) -> list[str]:
        """Return parsed list of Kafka bootstrap servers."""
        return [s.strip() for s in self.kafka_bootstrap_servers_raw.split(",") if s.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
