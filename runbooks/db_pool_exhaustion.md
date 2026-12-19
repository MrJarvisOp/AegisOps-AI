# Database Connection Pool Exhaustion
service: checkout-api

## Symptoms
- HTTP 503 or timeouts on `/checkout`
- `OperationalError: too many clients already` or pool wait time spikes

## Safe Diagnostics
- Check active DB connections and long-running queries in read-only mode.
- Inspect recent deployment rollout status.

## Remediation (Approval Required)
- `kubectl scale deployment checkout-api --replicas=4`
- `kubectl rollout undo deployment/checkout-api`