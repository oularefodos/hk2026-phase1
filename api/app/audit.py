"""Chained audit log (SUJET.md part 5).

Each row is linked to the previous one, like the custody chain:
    current_hash = SHA256(previous_hash + canonical_json(row content))
The row content is: at, action, role, case_id, reason, result, details. `details` never holds a
clear personal value (only pseudonyms, ids, counts).

Rows are written one at a time (an asyncio lock in this single web process), so the chain
cannot branch; `current_hash` is also UNIQUE in the table.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import hklib
from .metrics import metrics


def format_at(value: datetime) -> str:
    """The exact text used in the hash for the `at` column (microseconds, UTC)."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def row_hash(previous_hash: str, at: str, action: str, role, case_id, reason, result: str, details: dict) -> str:
    content = hklib.canonical_json({"at": at, "action": action, "role": role, "case_id": case_id,
                                    "reason": reason, "result": result, "details": details})
    return hklib.sha256_hex(previous_hash.encode("ascii") + content)


class AuditLog:
    def __init__(self, db):
        self.db = db
        self.lock = asyncio.Lock()
        self.head: str | None = None   # current_hash of the last row (None = not read yet)

    async def _read_head(self, conn) -> str:
        cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        row = await cur.fetchone()
        return row[0] if row else hklib.GENESIS_HASH

    async def write(self, action: str, result: str, *, role=None, case_id=None, reason=None,
                    details: dict | None = None) -> dict:
        details = details or {}
        async with self.lock:
            async with self.db.connection() as conn:
                if self.head is None:
                    self.head = await self._read_head(conn)
                now = datetime.now(timezone.utc)
                at = format_at(now)
                current = row_hash(self.head, at, action, role, case_id, reason, result, details)
                try:
                    cur = await conn.execute(
                        "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash,"
                        " current_hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING seq",
                        (now, action, role, case_id, reason, result, Jsonb(details), self.head, current))
                    seq = (await cur.fetchone())[0]
                    await conn.commit()
                except Exception:
                    self.head = None   # read the real head again next time
                    raise
                self.head = current
        metrics.audit_entries.labels(action=action, result=result).inc()
        return {"seq": seq, "at": at, "current_hash": current}

    async def verify(self) -> tuple[bool, int]:
        """Recompute the whole chain. Returns (valid, number of rows)."""
        async with self.db.connection() as conn:
            cur = await conn.execute(
                "SELECT at, action, role, case_id, reason, result, details, previous_hash, current_hash"
                " FROM audit_log ORDER BY seq")
            rows = await cur.fetchall()
        previous = hklib.GENESIS_HASH
        for at, action, role, case_id, reason, result, details, prev, current in rows:
            if prev != previous:
                return False, len(rows)
            details = details if isinstance(details, dict) else json.loads(details)
            if row_hash(prev, format_at(at), action, role, case_id, reason, result, details) != current:
                return False, len(rows)
            previous = current
        return True, len(rows)
