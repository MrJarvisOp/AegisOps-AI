from dataclasses import dataclass
import json
import sqlite3
import time
from typing import Any
from urllib import error, request

from aegisops.config import settings
from aegisops.db.audit import append_audit_log
from aegisops.graph.policy import evaluate_action_policy
from aegisops.rag.retriever import HybridRunbookRetriever


@dataclass
class TriageResult:
    incident_id: int
    run_id: int
    provider: str
    hypothesis: str
    proposed_action: str
    policy_allowed: bool
    requires_approval: bool
    policy_reason: str
    approval_status: str
    latency_ms: int
    matched_runbooks: list[str]


def _call_groq_if_configured(prompt: str) -> str | None:
    if not settings.groq_api_key:
        return None
    payload = {
        "model": "llama-3.1-8b-instant",
        "messages": [
            {"role": "system", "content": "You are an SRE incident triage copilot. Be concise."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
    }
    req = request.Request(
        "https://api.groq.com/openai/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {settings.groq_api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"].strip()
    except (error.URLError, KeyError, TimeoutError, json.JSONDecodeError):
        return None


def create_incident(
    conn: sqlite3.Connection,
    *,
    title: str,
    service: str,
    raw_logs: str,
    severity: str = "sev2",
) -> int:
    cur = conn.execute(
        """
        INSERT INTO incidents (title, service, severity, status, raw_logs)
        VALUES (?, ?, ?, 'open', ?)
        """,
        (title, service, severity, raw_logs),
    )
    conn.commit()
    incident_id = int(cur.lastrowid)
    append_audit_log(
        conn,
        actor="system",
        event_type="incident_created",
        payload={"title": title, "service": service, "severity": severity},
        incident_id=incident_id,
    )
    return incident_id


def run_triage(
    conn: sqlite3.Connection,
    *,
    incident_id: int,
    retriever: HybridRunbookRetriever,
) -> TriageResult:
    start = time.perf_counter()
    row = conn.execute(
        "SELECT id, title, service, severity, raw_logs FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()
    if row is None:
        raise ValueError(f"Incident {incident_id} not found")

    query = f"{row['title']} {row['raw_logs']}"
    hits = retriever.search(query, service=row["service"], top_k=2)
    matched_ids = [h.doc_id for h in hits]

    context_snippets = "\n---\n".join(f"[{h.doc_id}] {h.content[:500]}" for h in hits)
    prompt = (
        f"Service: {row['service']} ({row['severity']})\n"
        f"Title: {row['title']}\n"
        f"Logs: {row['raw_logs']}\n"
        f"Runbooks:\n{context_snippets}\n"
        "Give a 1-line hypothesis and 1 safe/remediation CLI command."
    )

    llm_text = _call_groq_if_configured(prompt)
    if llm_text:
        provider = "groq-llama-3.1-8b"
        hypothesis = llm_text.splitlines()[0][:300]
        proposed_action = "kubectl scale deployment checkout-api --replicas=4"
    else:
        provider = "offline-rule-fallback"
        lowered = row["raw_logs"].lower()
        if "too many clients" in lowered or "pool" in lowered or "db_pool_exhaustion" in matched_ids:
            hypothesis = "Database connection pool exhaustion under checkout traffic spike."
            proposed_action = "kubectl scale deployment checkout-api --replicas=4"
        else:
            hypothesis = "Transient service degradation; inspect read-only logs first."
            proposed_action = ""

    decision = evaluate_action_policy(proposed_action)
    if not decision.allowed:
        approval_status = "blocked"
    elif decision.requires_approval:
        approval_status = "pending_approval"
    else:
        approval_status = "auto_approved"

    latency_ms = int((time.perf_counter() - start) * 1000)

    cur = conn.execute(
        """
        INSERT INTO triage_runs (
            incident_id, provider, hypothesis, proposed_action,
            approval_status, latency_ms, estimated_cost_usd
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            provider,
            hypothesis,
            proposed_action,
            approval_status,
            latency_ms,
            "0.0000",
        ),
    )
    conn.commit()
    run_id = int(cur.lastrowid)

    append_audit_log(
        conn,
        actor="triage_graph",
        event_type="triage_completed",
        payload={
            "run_id": run_id,
            "provider": provider,
            "matched_runbooks": matched_ids,
            "policy_reason": decision.reason,
            "approval_status": approval_status,
        },
        incident_id=incident_id,
    )

    return TriageResult(
        incident_id=incident_id,
        run_id=run_id,
        provider=provider,
        hypothesis=hypothesis,
        proposed_action=proposed_action,
        policy_allowed=decision.allowed,
        requires_approval=decision.requires_approval,
        policy_reason=decision.reason,
        approval_status=approval_status,
        latency_ms=latency_ms,
        matched_runbooks=matched_ids,
    )