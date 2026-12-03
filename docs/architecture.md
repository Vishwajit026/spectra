# Spectra Architecture

## 1. Data Flow

```mermaid
flowchart TD
    Sensors["Network Sensors / Packet Capture"] -->|Flow Events| Kafka["Kafka (KRaft)"]
    Sensors -->|Raw PCAPs| MinIO["MinIO (pcaps bucket)"]
    Kafka --> Workers["Celery Worker Pool"]
    Redis["Redis Broker"] --> Workers
    Workers -->|Time-Series Metrics| TSDB["TimescaleDB"]
    Workers -->|Indexed Events| ES["Elasticsearch"]
    Workers -->|Entity & Attack Graph| Kuzu["Kuzu Graph DB"]
    Workers -->|Models & Artifacts| MinIO
    TSDB --> API["FastAPI (/api/v1)"]
    ES --> API
    Kuzu --> API
    MinIO --> API
    API -->|REST + WebSocket| UI["React + Vite Dashboard"]
```

## 2. Component Graph

```mermaid
flowchart LR
    subgraph Frontend["Frontend (React + TypeScript)"]
        Shell["Shell / Sidebar / Header"]
        Store["Zustand (useAppStore)"]
        Query["TanStack Query + Axios"]
        Common["Common UI (Card, Badge, Button, Loader)"]
    end

    subgraph Backend["Backend (FastAPI)"]
        Main["app.main (Lifespan + CORS + /health)"]
        Router["api.v1.router"]
        Deps["api.deps (DB, Auth, Pagination)"]
        Security["core.security (APIKeyHeader)"]
        Database["core.database (SQLAlchemy Async)"]
        Celery["workers.celery_app"]
    end

    Query -->|"/api/* & /ws/*"| Main
    Main --> Router
    Router --> Deps
    Deps --> Security
    Deps --> Database
```

## 3. Deployment (Docker Compose to Kubernetes Mapping)

```mermaid
flowchart TB
    subgraph Compose["Local Dev (docker-compose.yml)"]
        ExtNet["spectra-external"] --> FE["frontend :3000"]
        ExtNet --> BE["backend :8000"]
        IntNet["spectra-internal"] --> BE
        IntNet --> WK["worker-base"]
        IntNet --> Stores["TimescaleDB / ES / Kuzu / Kafka / Redis / MinIO"]
    end

    subgraph K8s["Production (Kubernetes)"]
        Ingress["Ingress / TLS"] --> FESvc["Deployment: frontend"]
        Ingress --> BESvc["Deployment: backend (HPA)"]
        BESvc --> WKSvc["Deployment: worker-base (HPA)"]
        WKSvc --> Stateful["StatefulSets & Managed Stores"]
    end
```
