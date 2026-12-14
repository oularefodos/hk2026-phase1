"""Check 1 (structure): the batch must match contracts/batch.schema.json and event.schema.json.

A full JSON-Schema library would be slow for 500 events, so this is a small hand-written
validator that follows the two schemas field by field (same names, types, sizes, enums,
`additionalProperties: false`). It returns an error message, or None when the batch is valid.
"""

from __future__ import annotations

import re
from datetime import datetime

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# RFC 3339 date-time (the "date-time" format of JSON Schema)
DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

BATCH_KEYS = frozenset({"batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
                        "pow_challenge", "pow_nonce", "pow_difficulty", "logs"})
EVENT_KEYS = frozenset({"log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip", "subject_id",
                        "actor", "action", "status", "free_text", "event_type"})
SOURCE_TYPES = frozenset({"http", "ssh", "db"})
EVENT_TYPES = frozenset({"normal", "ddos", "brute_force", "sqli", "secret_leak"})

# (field, min length, max length) for plain string fields of an event
EVENT_STRINGS = (("source_node", 1, 64), ("src_ip", 2, 45), ("dst_ip", 2, 45), ("subject_id", 1, 128),
                 ("actor", 1, 128), ("action", 1, 512), ("free_text", 0, 4096))


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_datetime(value) -> datetime | None:
    """RFC 3339 date-time with a time zone, or None."""
    if not isinstance(value, str) or not DATETIME_RE.match(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("z", "Z").replace("t", "T"))
    except ValueError:
        return None


def _string(value, low: int, high: int) -> bool:
    return isinstance(value, str) and low <= len(value) <= high


def validate_event(event) -> str | None:
    if not isinstance(event, dict):
        return "event is not an object"
    if event.keys() != EVENT_KEYS:
        return "event fields differ from event.schema.json"
    if not isinstance(event["log_id"], str) or not UUID_RE.match(event["log_id"]):
        return "log_id is not a uuid"
    if parse_datetime(event["timestamp"]) is None:
        return "timestamp is not an RFC 3339 date-time"
    if event["source_type"] not in SOURCE_TYPES:
        return "bad source_type"
    if event["event_type"] not in EVENT_TYPES:
        return "bad event_type"
    status = event["status"]
    if not is_int(status) or not 0 <= status <= 599:
        return "bad status"
    for name, low, high in EVENT_STRINGS:
        if not _string(event[name], low, high):
            return f"bad {name}"
    return None


def validate_batch(batch) -> str | None:
    if not isinstance(batch, dict):
        return "body is not a JSON object"
    if batch.keys() != BATCH_KEYS:
        return "envelope fields differ from batch.schema.json"
    if not isinstance(batch["batch_id"], str) or not UUID_RE.match(batch["batch_id"]):
        return "batch_id is not a uuid"
    if parse_datetime(batch["created_at"]) is None:
        return "created_at is not an RFC 3339 date-time"
    if not _string(batch["source_module"], 1, 64):
        return "bad source_module"
    if not _string(batch["public_key"], 80, 1024) or not B64_RE.match(batch["public_key"]):
        return "bad public_key"
    if not isinstance(batch["payload_hash"], str) or not HEX64_RE.match(batch["payload_hash"]):
        return "bad payload_hash"
    if not _string(batch["signature"], 80, 256) or not B64_RE.match(batch["signature"]):
        return "bad signature"
    if not _string(batch["pow_challenge"], 8, 128):
        return "bad pow_challenge"
    if not is_int(batch["pow_nonce"]) or batch["pow_nonce"] < 0:
        return "bad pow_nonce"
    if not is_int(batch["pow_difficulty"]) or batch["pow_difficulty"] not in (6, 8):
        return "bad pow_difficulty"
    logs = batch["logs"]
    if not isinstance(logs, list) or not 1 <= len(logs) <= 500:
        return "logs must hold 1 to 500 events"
    for index, event in enumerate(logs):
        error = validate_event(event)
        if error:
            return f"logs[{index}]: {error}"
    return None
