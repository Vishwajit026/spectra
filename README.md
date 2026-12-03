# Spectra — Network Threat Intelligence & NIDS Dashboard

**Spectra** is a full-stack, real-time Network Intrusion Detection System (NIDS) and Threat Intelligence platform combining signature rules, supervised & unsupervised ML, graph neural networks, context-aware alert fusion, and automated enrichment behind a live React + TypeScript dashboard.

---

## Architecture Overview

```mermaid
flowchart LR
    Sensor["Live Sensor / Suricata EVE / Zeek"] -->|POST /api/v1/ingest/*| API["FastAPI Backend (:8000)"]
    API --> Kafka["Kafka (KRaft)"]
    API --> Celery["Celery Queues (Redis)"]
    Celery --> Sig["Signature Worker"]
    Celery --> Sup["Supervised ML Worker (ONNX + SHAP)"]
    Celery --> Unsup["Unsupervised Worker (AE + Isolation Forest)"]
    Celery --> Graph["Graph GNN Worker"]
    Sig --> Fusion["Fusion v2 + Enrichment"]
    Sup --> Fusion
    Unsup --> Fusion
    Graph --> Fusion
    Fusion --> TSDB["TimescaleDB"]
    Fusion -->|Redis Pub/Sub| SSE["SSE /api/v1/alerts/stream"]
    SSE --> UI["React + Vite PWA (:3000)"]
```

---

## What Spectra Does

### 1. Multi-Engine Threat Detection (`backend/app/workers/`)
- **Signature Engine (`signature` queue):** Parses Suricata EVE alerts and Zeek notices (`SSL::Invalid_Server_Cert`, `HTTP::SQL_Injection`, `DNS::Tunneling`), mapping severity and MITRE ATT&CK IDs.
- **Supervised ML Engine (`supervised` queue):** Extracts 52 shared flow features (`ml/features/flow_features.py`), runs ONNX Runtime (`CPUExecutionProvider`), and computes top-5 SHAP feature attributions.
- **Unsupervised Anomaly Engine (`unsupervised` queue):** Combines Autoencoder (ONNX) reconstruction MSE and Isolation Forest (`scikit-learn`) scores normalized to `0–100`.
- **Graph Lateral-Movement Engine (`graph` queue):** Aggregates 5-minute flow windows into host-node / flow-edge graphs and scores lateral movement via GNN inference.
- **Graceful Degradation & Observability:** Missing model artifacts log a warning, set `model_load_status{model}=0`, and emit zero-score without crashing workers. Every worker exports Prometheus metrics (`detections_total`, `detection_latency_seconds`, `model_load_status`).

### 2. Fusion Engine v2 & Async Enrichment (`backend/app/workers/fusion/`, `backend/app/enrichment/`)
- **Context-Aware Weighting:** Dynamically selects engine weights per MITRE technique (e.g., higher graph weight `0.3` for `T1021` lateral movement, higher signature weight `0.6` for `T1071.001` C2), configurable via `FUSION_TECHNIQUE_WEIGHTS_JSON`.
- **Suppression & Clustering:** Applies suppression rules (`FUSION_SUPPRESSION_RULES_JSON`), computes engine-agreement confidence, and clusters related alerts into incidents with cosine `DBSCAN`.
- **Cached Enrichment Pipeline:** Runs GeoIP, ASN, JA3/JA3S malware family lookup, Threat Intel hooks, and MITRE technique inference concurrently (`2s` timeout per enricher) with Redis caching (`enrich:*` keys).

### 3. Real-Time Dashboard & Analyst Tooling (`frontend/src/`)
- **Live Pulse & Timeline:** Continuous `d3-force` network graph and virtualized (`@tanstack/react-virtual`) alert stream updated in real time over a single multiplexed SSE connection (`/api/v1/alerts/stream`) with exponential backoff (`1s`–`30s`) and header `ConnectionIndicator`.
- **Host Profile (`/hosts`):** Virtualized asset inventory with slide-over behavioral baselines, threat intelligence, and live score updates.
- **Hunt Builder (`/hunt`):** Visual query builder over network flows.
- **MITRE ATT&CK Heatmap (`/mitre`):** Canvas-rendered tactic/technique coverage matrix.
- **Model Observatory (`/models`):** Precision, recall, F1 sparklines, FP/day, feature/prediction drift, and retrain triggers.
- **Rule Workshop (`/rules`):** Monaco Suricata rule editor, syntax & PCAP test harness, git-backed versioning (`/history`), and idempotent sensor deployment with automatic rollback.
- **PWA Offline Support:** Workbox service worker caches alerts, assets, and models (`GET` requests) with an `OfflineBanner` fallback.

---

## Services (`docker-compose.yml`)

| Service | Image / Build | Port(s) | Purpose |
| :--- | :--- | :--- | :--- |
| `timescaledb` | `timescale/timescaledb:latest-pg16` | `5432` | Hypertables for flows, alerts, and model metrics |
| `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.13.0` | `9200`, `9300` | Log & event indexing |
| `kuzu` | `spectra-backend:latest` | `8001` (container `8000`) | Embedded Kuzu graph database |
| `kafka` | `confluentinc/cp-kafka:7.5.0` | `9092` | KRaft event streaming (`suricata.eve`, `zeek.*`, `flows.raw`, `alerts.*`, `model.retrain`) |
| `redis` | `redis:7-alpine` | `6379` | Celery broker, enrichment cache, SSE pub/sub, `audit:log` stream |
| `minio` | `cgr.dev/chainguard/minio:latest` | `9000`, `9001` | S3-compatible storage for PCAPs and ONNX model artifacts |
| `backend` | `backend/Dockerfile` | `8000` | FastAPI REST + SSE + Scalar API docs (`/docs`) |
| `worker-base` + 5 queues | `backend/Dockerfile.worker` | — | Celery workers (`signature`, `supervised`, `unsupervised`, `graph`, `fusion`) |
| `live-sensor` | `spectra-backend:latest` | host net | Captures live `/proc/net/{tcp,udp}` & Suricata `eve.json` to `/api/v1/ingest/eve` |
| `frontend` | `frontend/Dockerfile` | `3000` | React + TypeScript + Vite dashboard |

---

## Quickstart

### Option 1: Docker Compose / GitHub Codespaces (Full Real-Time Stack)

```bash
cp .env.example .env
# Populate POSTGRES_PASSWORD, SECRET_KEY, API_KEY, and VITE_API_KEY in .env
docker compose build backend worker-base frontend
docker compose up -d
docker compose exec -T kafka sh -s < scripts/create_kafka_topics.sh
```

- **Dashboard:** `http://localhost:3000`
- **Scalar API Docs:** `http://localhost:8000/docs`
- **Load Optional 50k Flow / 500 Alert Demo Dataset:** `docker compose exec backend python /app/scripts/demo_data.py`

### Option 2: Local Standalone Demo Mode (No Docker)

```powershell
# Terminal 1 — Backend (in backend/)
$env:LOCAL_DEMO_MODE="true"; uv run uvicorn app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — Frontend (in frontend/)
npm run dev
```

---

## Security, RBAC & API Reference

- **Authentication & RBAC (`backend/app/core/security.py`):** Supports `admin`, `analyst`, and `viewer` roles via `require_role()`, applied to mutating rule and model-retrain endpoints.
- **SSE Auth:** `/api/v1/alerts/stream` accepts `?api_key=...` (for browser `EventSource`) or `X-API-Key`.
- **Audit Log (`backend/app/core/audit.py`):** Appends mutating actions (`create`, `update`, `delete`, `deploy`, `retrain`) to the Redis `audit:log` stream.
- **Interactive Docs:** Open `/docs` (Scalar UI) or `/openapi.json`.

---

## Testing, Observability & Deployment

- **Backend CI (`backend/`):** `uv run ruff check . ../ml ../scripts && uv run mypy --strict app && uv run pytest --cov=app --cov-fail-under=90`
- **Frontend CI (`frontend/`):** `npm run lint && npm run typecheck && npm test && npm run build`
- **Kubernetes / Helm:** Chart in `helm/spectra/` (`values-dev.yaml`, `values-staging.yaml`, `values-prod.yaml`, HPA, PDB, NetworkPolicy, ServiceMonitor, SealedSecrets).
- **Grafana Dashboards:** `monitoring/grafana/dashboards/` (`spectra-alerts.json`, `spectra-latency.json`, `spectra-throughput.json`, `spectra-models.json`).
- **Operational Runbooks:** `docs/runbooks/` (`incident-response.md`, `model-retrain.md`, `rule-deploy.md`, `sensor-management.md`, `backup-restore.md`, `scaling.md`, `troubleshooting.md`).
