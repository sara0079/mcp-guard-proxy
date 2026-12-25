import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

DB_PATH = Path(__file__).resolve().parent.parent / "mcp_guard_audit.db"

SECRET_REDACT_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-\.]{6,})['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"sk-[a-zA-Z0-9]{16,}"), "[REDACTED_KEY]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{20,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
]


def redact_sensitive(text: str) -> str:
    cleaned = text
    for pattern, repl in SECRET_REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def init_audit_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                direction TEXT NOT NULL,
                method TEXT NOT NULL,
                tool_name TEXT,
                decision TEXT NOT NULL,
                severity TEXT NOT NULL,
                reason TEXT NOT NULL,
                payload_sanitized TEXT NOT NULL
            )
            """
        )


def log_mcp_event(
    direction: str,
    method: str,
    tool_name: str,
    decision: str,
    severity: str,
    reason: str,
    payload: Dict[str, Any],
) -> None:
    init_audit_db()
    safe_json = redact_sensitive(json.dumps(payload, ensure_ascii=False))
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO mcp_events (timestamp, direction, method, tool_name, decision, severity, reason, payload_sanitized)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                direction,
                method,
                tool_name,
                decision,
                severity,
                reason,
                safe_json,
            ),
        )


def fetch_recent_events(limit: int = 100) -> List[Dict[str, Any]]:
    init_audit_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM mcp_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]