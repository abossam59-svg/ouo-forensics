"""
OUO-Forensics — SQLite Evidence Store
Stores all investigations and evidence persistently.
"""

import sqlite3
import json
import os
from typing import Optional
from .evidence import Evidence, Investigation, EvidenceType, Confidence


DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "ouo-forensics.db")


def get_db(path: str = DB_PATH) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    _init_tables(conn)
    return conn


def _init_tables(conn: sqlite3.Connection):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS investigations (
        case_id TEXT PRIMARY KEY,
        target_input TEXT,
        target_type TEXT,
        created_at TEXT,
        status TEXT DEFAULT 'active',
        notes TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS evidence (
        id TEXT PRIMARY KEY,
        case_id TEXT,
        source TEXT,
        finding_type TEXT,
        value TEXT,
        description TEXT,
        confidence TEXT,
        method TEXT,
        raw_data TEXT,
        links_to TEXT,
        tags TEXT,
        timestamp TEXT,
        FOREIGN KEY (case_id) REFERENCES investigations(case_id)
    );
    CREATE INDEX IF NOT EXISTS idx_ev_case ON evidence(case_id);
    CREATE INDEX IF NOT EXISTS idx_ev_type ON evidence(finding_type);
    CREATE INDEX IF NOT EXISTS idx_ev_value ON evidence(value);
    CREATE INDEX IF NOT EXISTS idx_ev_source ON evidence(source);
    """)
    conn.commit()


def save_investigation(conn: sqlite3.Connection, inv: Investigation):
    conn.execute(
        "INSERT OR REPLACE INTO investigations VALUES (?,?,?,?,?,?)",
        (inv.case_id, inv.target_input, inv.target_type,
         inv.created_at, inv.status, inv.notes)
    )
    conn.commit()


def save_evidence(conn: sqlite3.Connection, ev: Evidence):
    conn.execute(
        "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (ev.id, ev.case_id, ev.source, ev.finding_type.value,
         ev.value, ev.description, ev.confidence.value, ev.method,
         json.dumps(ev.raw_data, ensure_ascii=False),
         json.dumps(ev.links_to), json.dumps(ev.tags), ev.timestamp)
    )
    conn.commit()


def save_all_evidence(conn: sqlite3.Connection, evidence_list: list[Evidence]):
    for ev in evidence_list:
        save_evidence(conn, ev)


def load_investigation(conn: sqlite3.Connection, case_id: str) -> Optional[Investigation]:
    row = conn.execute("SELECT * FROM investigations WHERE case_id=?", (case_id,)).fetchone()
    if not row:
        return None
    inv = Investigation(
        case_id=row["case_id"], target_input=row["target_input"],
        target_type=row["target_type"], created_at=row["created_at"],
        status=row["status"], notes=row["notes"]
    )
    for er in conn.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY timestamp", (case_id,)):
        ev = Evidence(
            id=er["id"], case_id=er["case_id"], source=er["source"],
            finding_type=EvidenceType(er["finding_type"]),
            value=er["value"], description=er["description"],
            confidence=Confidence(er["confidence"]), method=er["method"],
            raw_data=json.loads(er["raw_data"]),
            links_to=json.loads(er["links_to"]),
            tags=json.loads(er["tags"]), timestamp=er["timestamp"]
        )
        inv.evidence.append(ev)
    return inv


def list_investigations(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT i.*, COUNT(e.id) as findings FROM investigations i "
        "LEFT JOIN evidence e ON i.case_id = e.case_id "
        "GROUP BY i.case_id ORDER BY i.created_at DESC"
    ).fetchall()
    return [dict(r) for r in rows]


def search_evidence(conn: sqlite3.Connection, query: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM evidence WHERE value LIKE ? OR description LIKE ? ORDER BY timestamp DESC",
        (f"%{query}%", f"%{query}%")
    ).fetchall()
    return [dict(r) for r in rows]
