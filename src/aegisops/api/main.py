from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from aegisops.db.audit import append_audit_log, verify_audit_chain
from aegisops.db.models import init_db
from aegisops.db.session import get_connection
from aegisops.graph.triage import create_incident, run_triage
from aegisops.rag.retriever import HybridRunbookRetriever

app = FastAPI(title="AegisOps AI", version="0.1.0")
retriever = HybridRunbookRetriever.from_directory("runbooks")


@app.on_event("startup")
def on_startup() -> None:
    conn = get_connection()
    try:
        init_db(conn)
    finally:
        conn.close()


class TriageRequest(BaseModel):
    title: str
    service: str
    raw_logs: str
    severity: str = "sev2"


class ApprovalRequest(BaseModel):
    approver: str
    approved: bool
    note: str = ""


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/incidents/triage")
def triage_incident(req: TriageRequest) -> dict:
    conn = get_connection()
    try:
        init_db(conn)
        inc_id = create_incident(
            conn,
            title=req.title,
            service=req.service,
            raw_logs=req.raw_logs,
            severity=req.severity,
        )
        res = run_triage(conn, incident_id=inc_id, retriever=retriever)
        return res.__dict__
    finally:
        conn.close()


@app.post("/runs/{run_id}/approve")
def approve_run(run_id: int, req: ApprovalRequest) -> dict:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, incident_id, approval_status FROM triage_runs WHERE id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Triage run not found")
        if row["approval_status"] == "blocked":
            raise HTTPException(status_code=400, detail="Blocked actions cannot be approved")

        new_status = "approved" if req.approved else "rejected"
        conn.execute(
            "UPDATE triage_runs SET approval_status = ? WHERE id = ?",
            (new_status, run_id),
        )
        conn.commit()

        audit_entry = append_audit_log(
            conn,
            actor=req.approver,
            event_type="run_approval_decision",
            payload={"run_id": run_id, "decision": new_status, "note": req.note},
            incident_id=row["incident_id"],
        )
        return {"run_id": run_id, "approval_status": new_status, "audit": audit_entry}
    finally:
        conn.close()


@app.get("/audit/verify")
def audit_verify() -> dict:
    conn = get_connection()
    try:
        valid, count = verify_audit_chain(conn)
        return {"valid": valid, "entries": count}
    finally:
        conn.close()