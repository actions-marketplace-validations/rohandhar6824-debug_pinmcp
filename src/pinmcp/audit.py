"""Tamper-evident hash-chained local SQLite audit ledger (Company tier)."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pinmcp.canon import canonical_json, sha256_canonical

GENESIS_HASH = "0" * 64

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    server_name TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def _compute_entry_hash(prev_hash: str, fields: dict[str, str]) -> str:
    payload = {"prev_hash": prev_hash, **fields}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class AuditLogger:
    """Thread-safe, Windows-safe SQLite logger with SHA-256 hash chaining."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._lock, contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            conn.execute(SCHEMA_SQL)
            conn.commit()

    def record(
        self,
        server_name: str,
        event_type: str,
        tool_name: str,
        action: str,
        rule_id: str = "",
        reason: str = "",
        arguments: Any = None,
    ) -> str:
        """Append one tamper-evident event and return its SHA-256 entry_hash."""
        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        args_hash = sha256_canonical(arguments) if arguments is not None else ""
        fields = {
            "timestamp_utc": timestamp_utc,
            "server_name": server_name,
            "event_type": event_type,
            "tool_name": tool_name,
            "rule_id": rule_id,
            "action": action,
            "reason": reason,
            "args_sha256": args_hash,
        }

        with self._lock, contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row[0] if row else GENESIS_HASH
            entry_hash = _compute_entry_hash(prev_hash, fields)
            conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp_utc, server_name, event_type, tool_name,
                    rule_id, action, reason, args_sha256, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fields["timestamp_utc"],
                    fields["server_name"],
                    fields["event_type"],
                    fields["tool_name"],
                    fields["rule_id"],
                    fields["action"],
                    fields["reason"],
                    fields["args_sha256"],
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()
            return entry_hash


def verify_audit_db(db_path: Path) -> tuple[bool, int, str]:
    """Verify every row in the SQLite audit ledger against its SHA-256 hash chain."""
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"Audit database not found: {path}")

    expected_prev = GENESIS_HASH
    count = 0
    with contextlib.closing(sqlite3.connect(str(path))) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()
        for row in rows:
            count += 1
            if row["prev_hash"] != expected_prev:
                return (
                    False,
                    count,
                    f"TAMPER DETECTED at event id={row['id']}: prev_hash mismatch.",
                )
            fields = {
                "timestamp_utc": row["timestamp_utc"],
                "server_name": row["server_name"],
                "event_type": row["event_type"],
                "tool_name": row["tool_name"],
                "rule_id": row["rule_id"],
                "action": row["action"],
                "reason": row["reason"],
                "args_sha256": row["args_sha256"],
            }
            recomputed = _compute_entry_hash(expected_prev, fields)
            if row["entry_hash"] != recomputed:
                return (
                    False,
                    count,
                    f"TAMPER DETECTED at event id={row['id']}: entry_hash mismatch.",
                )
            expected_prev = row["entry_hash"]

    return True, count, f"Verified {count} audit event(s); SHA-256 hash chain intact."


def export_audit_db(db_path: Path, fmt: str = "jsonl") -> str:
    """Export audit ledger rows as JSONL or CSV for SOC2 / compliance pipelines."""
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"Audit database not found: {path}")
    if fmt not in ("jsonl", "csv"):
        raise ValueError("Export format must be 'jsonl' or 'csv'.")

    columns = [
        "id",
        "timestamp_utc",
        "server_name",
        "event_type",
        "tool_name",
        "rule_id",
        "action",
        "reason",
        "args_sha256",
        "prev_hash",
        "entry_hash",
    ]
    with contextlib.closing(sqlite3.connect(str(path))) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()

    if fmt == "jsonl":
        lines = [
            json.dumps({col: row[col] for col in columns}, ensure_ascii=False)
            for row in rows
        ]
        return "\n".join(lines) + ("\n" if lines else "")

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns)
    writer.writeheader()
    for row in rows:
        writer.writerow({col: row[col] for col in columns})
    return buf.getvalue()