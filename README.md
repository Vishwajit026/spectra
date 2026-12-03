# Spectra — Network Threat Intelligence Dashboard

**Real-time, multi-signal Network Intrusion Detection & Threat Intelligence platform.**

## Architecture Overview

```mermaid
flowchart LR
    Ingest["Network Flows / PCAPs"] --> Kafka["Kafka (KRaft)"]
    Kafka --> Workers["Celery Workers"]
    Workers --> TSDB["TimescaleDB"]
    Workers --> ES["Elasticsearch"]
    Workers --> Kuzu["Kuzu Graph DB"]
    Workers --> MinIO["MinIO (S3)"]
    Redis["Redis"] --> Workers
    TSDB --> API["FastAPI Backend"]
    ES --> API
    Kuzu --> API
    MinIO --> API
    Redis --> API
    API --> UI["React + Vite Frontend"]
```

## Services

| Service | Image | Port(s) | Purpose |
| :--- | :--- | :--- | :--- |
| `timescaledb` | `timescale/timescaledb:latest-pg16` | `5432` | Time-series network flow & alert storage (`spectra` DB) |
| `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.13.0` | `9200`, `9300` | Full-text log & threat event indexing |
| `kuzu` | `kuzudb/kuzu:latest` | `8001` (container `8000`) | Embedded graph DB for lateral movement & asset relationships |
| `kafka` | `confluentinc/cp-kafka:7.5.0` | `9092` | High-throughput event streaming (KRaft mode) |
| `redis` | `redis:7-alpine` | `6379` | Celery broker, result backend, and cache |
| `minio` | `minio/minio:latest` | `9000`, `9001` | Object storage (`pcaps`, `models`, `artifacts` buckets) |
| `backend` | `backend/Dockerfile` | `8000` | FastAPI REST & WebSocket gateway |
| `frontend` | `frontend/Dockerfile` | `3000` | React + TypeScript + Vite dashboard with HMR |
| `worker-base` | `backend/Dockerfile.worker` | — | Celery distributed task & ML inference worker |

## Quickstart

```bash
cp .env.example .env
make up
```

Verify all 9 services are healthy:

```bash
docker compose ps
curl -s http://localhost:8000/health
```

## Development Workflow

- **Open backend shell:** `make shell-backend`
- **Open frontend shell:** `make shell-frontend`
- **Open database shell:** `make shell-db`
- **Run all tests:** `make test`
- **Run linters & typechecks:** `make lint && make typecheck`
- **Run full local CI:** `make ci-local`
