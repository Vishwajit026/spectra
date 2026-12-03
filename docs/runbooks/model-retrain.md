# Model Retrain Runbook

## 1. Trigger Retrain
```bash
curl -X POST http://localhost:8000/api/v1/models/supervised/retrain \
  -H "X-API-Key: $ADMIN_API_KEY"
```

## 2. Verify Artifact Sync
```bash
docker compose exec worker-supervised python -m app.workers.model_sync
```

## 3. Validate Metrics
- Open Model Observatory → verify F1 and FP/day stabilize.
