# AegisOps AI

CPU-only, zero-GPU AI incident triage, hybrid runbook retrieval, and hash-chained compliance copilot built with **FastAPI**, **SQLite (`sqlite3`)**, and deterministic **HITL policy gates**.

## Architecture Highlights
- **Zero-Cython SQLite Layer (`src/aegisops/db/`)**: Uses Python's stdlib `sqlite3` with WAL mode, foreign keys, and SQLite triggers enforcing append-only immutability on `audit_logs`.
- **Tamper-Evident Audit Chain (`audit.py`)**: SHA-256 hash-chained audit events with `/audit/verify` integrity checks.
- **Deterministic Policy Gate (`src/aegisops/graph/policy.py`)**: Blocks destructive commands (`DROP TABLE`, `rm -rf`) and routes mutating actions (`kubectl scale/apply/rollout undo`) to human approval.
- **Hybrid Runbook Retriever (`src/aegisops/rag/retriever.py`)**: BM25-style scoring + service/exact-phrase boosting with no GPU or heavy local weights.
- **Triage Orchestrator & API (`src/aegisops/graph/triage.py`, `src/aegisops/api/main.py`)**: End-to-end incident creation, optional Groq LLM triage with offline rule fallback, and `/runs/{run_id}/approve` workflow.

## Quickstart
```powershell
$env:PYTHONPATH="src"
python -m uvicorn aegisops.api.main:app --host 127.0.0.1 --port 8000