import sqlite3

from aegisops.db.audit import append_audit_log, verify_audit_chain
from aegisops.db.models import init_db
from aegisops.graph.policy import evaluate_action_policy
from aegisops.graph.triage import create_incident, run_triage
from aegisops.rag.retriever import HybridRunbookRetriever, RunbookChunk


def test_end_to_end_triage_and_tamper_detection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_db(conn)

    retriever = HybridRunbookRetriever(
        chunks=[
            RunbookChunk(
                doc_id="db_pool_exhaustion",
                title="DB Pool Exhaustion",
                service="checkout-api",
                content="too many clients already; kubectl scale deployment checkout-api --replicas=4",
            )
        ]
    )

    inc_id = create_incident(
        conn,
        title="Checkout 503",
        service="checkout-api",
        raw_logs="OperationalError: too many clients already",
    )
    res = run_triage(conn, incident_id=inc_id, retriever=retriever)
    assert res.approval_status == "pending_approval"

    ok, count = verify_audit_chain(conn)
    assert ok is True
    assert count == 2

    # Immutable trigger should block direct UPDATE on audit_logs
    try:
        conn.execute("UPDATE audit_logs SET actor = 'tampered' WHERE id = 1")
        assert False, "Expected immutable trigger to block UPDATE"
    except sqlite3.IntegrityError:
        pass

    append_audit_log(conn, actor="tester", event_type="ping", payload={"ok": True}, incident_id=inc_id)
    assert verify_audit_chain(conn)[0] is True


def test_policy_blocks_destructive_commands():
    decision = evaluate_action_policy("DROP TABLE incidents;")
    assert decision.allowed is False
    assert decision.requires_approval is False