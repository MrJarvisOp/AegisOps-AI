import json
import sqlite3
from typing import Any

from aegisops.db.models import compute_audit_hash

GENESIS_HASH = "0" * 64


def append_audit_log(
    conn: sqlite3.Connection,
    *,
    actor: str,
    event_type: str,
    payload: dict[str, Any],
    incident_id: int | None = None,
) -> dict[str, Any]:
    row = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = row["entry_hash"] if row else GENESIS_HASH
    entry_hash = compute_audit_hash(prev_hash, actor, event_type, payload)
    payload_json = json.dumps(payload, sort_keys=True)

    cur = conn.execute(
        """
        INSERT INTO audit_logs (incident_id, actor, event_type, payload_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (incident_id, actor, event_type, payload_json, prev_hash, entry_hash),
    )
    conn.commit()
    return {
        "id": cur.lastrowid,
        "incident_id": incident_id,
        "actor": actor,
        "event_type": event_type,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(conn: sqlite3.Connection) -> tuple[bool, int]:
    rows = conn.execute(
        "SELECT id, actor, event_type, payload_json, prev_hash, entry_hash FROM audit_logs ORDER BY id ASC"
    ).fetchall()
    expected_prev = GENESIS_HASH
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return False, r["id"]
        payload = json.loads(r["payload_json"])
        recomputed = compute_audit_hash(expected_prev, r["actor"], r["event_type"], payload)
        if recomputed != r["entry_hash"]:
            return False, r["id"]
        expected_prev = r["entry_hash"]
    return True, len(rows)