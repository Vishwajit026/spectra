# Incident Response Runbook

## 1. Triage (0-15 min)
- Open Dashboard → Timeline filtered by `severity=critical/high`
- Check Host Profile for affected assets
- Verify MITRE Heatmap coverage for techniques seen

## 2. Containment (15-60 min)
- Rule Workshop: Create block/alert rule for attacker IP
- Deploy to sensors via Rule Workshop → Deploy
- Verify in Timeline: new alerts stopped

## 3. Investigation (1-4 hrs)
- Hunt Builder: Query related flows (`src_ip`, `ja3`, `mitre_technique_ids`)
- Export PCAP from MinIO (`mc cp minio/pcaps/<id>.pcap .`)
- Check Model Observatory for drift during attack

## 4. Recovery
- Remove temporary block rule after infrastructure rotates
- Update threat intel feeds and document lessons learned
