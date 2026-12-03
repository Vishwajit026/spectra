# Troubleshooting Runbook

## SSE Stream Not Updating
- Verify `curl -N http://localhost:8000/api/v1/alerts/stream` emits `event: connected`.
- Check Redis pub/sub channels: `redis-cli PUBSUB CHANNELS`.

## Worker Model Load Failure
- Check `model_load_status` metric in Prometheus (`0` = degraded).
- Re-run `python -m app.workers.model_sync`.
