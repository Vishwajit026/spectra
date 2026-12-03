# Backup & Restore Runbook

## Database Backup
```bash
make db-backup
```

## Database Restore
```bash
make db-restore
```

## Verify Recovery
```bash
curl -sf http://localhost:8000/ready
```
