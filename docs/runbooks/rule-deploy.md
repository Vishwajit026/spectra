# Rule Deploy Runbook

## 1. Validate Syntax & Test Against PCAP
```bash
curl -X POST http://localhost:8000/api/v1/rules/test \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"rule_text":"alert tcp any any -> any any (msg:\"Test\"; sid:1000001; rev:1;)"}'
```

## 2. Deploy to Sensors
```bash
curl -X POST http://localhost:8000/api/v1/rules/1000001/deploy \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '["all"]'
```

## 3. Rollback
- Automatic rollback restores `/etc/suricata/rules/local.rules.bak` if `suricatactl reload-rules` fails.
