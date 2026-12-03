# Scaling Runbook

## Scale Detection Workers (Kubernetes)
```bash
kubectl scale deployment spectra-worker-supervised --replicas=4 -n prod
kubectl scale deployment spectra-worker-fusion --replicas=3 -n prod
```

## Check HPA Status
```bash
kubectl get hpa -n prod
```
