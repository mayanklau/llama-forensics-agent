"""
Case Memory — long-term case knowledge base using SQLite.
Stores completed investigation results for retrieval-augmented forensics.
"""

import json
import time
import sqlite3
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class CaseMemory:
    """Long-term memory storing completed investigation cases for retrieval."""

    def __init__(self, db_path: str = "data/case_memory.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Initialize SQLite database schema."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS cases (
                        case_id TEXT PRIMARY KEY,
                        incident_type TEXT NOT NULL,
                        findings TEXT,
                        trace TEXT,
                        attack_chains TEXT,
                        iocs TEXT,
                        confidence REAL DEFAULT 0.0,
                        created_at REAL,
                        tags TEXT
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_type ON cases(incident_type)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_created_at ON cases(created_at)")
        except Exception as e:
            logger.warning(f"Case memory DB init failed (will use in-memory fallback): {e}")
            self._fallback_store = {}

    def store_case(self, case_id: str, incident_type: str, findings: dict, trace=None, **kwargs):
        """Store a completed investigation."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO cases
                       (case_id, incident_type, findings, trace, confidence, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        case_id,
                        incident_type,
                        json.dumps(findings),
                        json.dumps(trace.get_history_text() if trace and hasattr(trace, 'get_history_text') else ""),
                        findings.get("confidence", 0.0),
                        time.time(),
                    ),
                )
        except Exception as e:
            logger.error(f"Failed to store case {case_id}: {e}")
            if hasattr(self, '_fallback_store'):
                self._fallback_store[case_id] = {"incident_type": incident_type, "findings": findings}

    def get_similar_cases(self, incident_type: str, limit: int = 3) -> str:
        """Retrieve similar historical cases for context."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                rows = conn.execute(
                    "SELECT case_id, findings, confidence FROM cases WHERE incident_type = ? ORDER BY created_at DESC LIMIT ?",
                    (incident_type, limit),
                ).fetchall()

            if not rows:
                return ""

            summaries = []
            for case_id, findings_json, confidence in rows:
                findings = json.loads(findings_json) if findings_json else {}
                summaries.append(
                    f"Case {case_id} (confidence: {confidence:.2f}): "
                    f"{findings.get('findings', 'No summary')[:200]}"
                )
            return "\n".join(summaries)
        except Exception:
            return ""

    def get_case(self, case_id: str) -> Optional[dict]:
        """Retrieve a specific case."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if row:
                return {"case_id": row[0], "incident_type": row[1], "findings": json.loads(row[2] or "{}")}
            return None
        except Exception:
            return None
