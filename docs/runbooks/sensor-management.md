# Sensor Management Runbook

## Add a Sensor
1. Provision Suricata + Filebeat/Vector pointing EVE JSON to `/api/v1/ingest/eve` or Kafka `suricata.eve`.
2. Add sensor hostname to inventory and verify SSH access for Rule Workshop deploys.

## Remove a Sensor
1. Drain sensor traffic and remove from deployment target list.
2. Revoke sensor API key and verify `audit:log` in Redis.
