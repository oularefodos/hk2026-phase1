"""Pure (no I/O) steps of the ingestion: checks 1 to 6, then cleaning and the archive object.

Kept free of database and network code so each step can be unit-tested and timed alone.
Web analogy: this is the "service layer"; main.py holds the routes, ingest.py writes to the base.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import ec

from . import hklib
from .config import CLOCK_SKEW_SECONDS
from .crypto import seal
from .redaction import CachedRedactor
from .schema import parse_datetime, validate_batch

ARCHIVE_FORMAT = "hk2026-archive/1"
MANIFEST_FORMAT = "hk2026-manifest/1"


class Rejected(Exception):
    """A failed check. `cause` is one of structure|pow|hash|key|signature|clock|replay."""

    def __init__(self, cause: str, http_code: int, detail: str):
        super().__init__(detail)
        self.cause, self.http_code, self.detail = cause, http_code, detail


@dataclass
class Batch:
    """A batch that passed checks 1 to 6."""
    envelope: dict
    canon_events: list[bytes]
    payload_hash: str
    created_at: datetime
    leaves: list[bytes] = field(default_factory=list)
    merkle_root: str = ""


def parse_and_check_structure(body: bytes) -> dict:
    """Check 1. Returns the parsed envelope or raises Rejected(structure, 422)."""
    try:
        envelope = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise Rejected("structure", 422, f"invalid JSON: {type(exc).__name__}") from None
    error = validate_batch(envelope)
    if error:
        raise Rejected("structure", 422, error)
    return envelope


def check_pow(envelope: dict, required_bits: int) -> None:
    """Check 2, on the ANNOUNCED payload_hash, with the difficulty required by the SERVER."""
    if not hklib.pow_ok(envelope["pow_challenge"], envelope["payload_hash"], envelope["pow_nonce"], required_bits):
        raise Rejected("pow", 429, f"proof of work below {required_bits} bits")


def check_hash(envelope: dict) -> tuple[list[bytes], str]:
    """Check 3. Canonical JSON of each event, joined, is exactly canonical_json(logs)."""
    try:
        canon_events = [hklib.canonical_json(event) for event in envelope["logs"]]
    except (ValueError, UnicodeEncodeError):  # e.g. a lone surrogate cannot be UTF-8 encoded
        raise Rejected("hash", 422, "logs cannot be canonicalised") from None
    payload = b"[" + b",".join(canon_events) + b"]"
    computed = hashlib.sha256(payload).hexdigest()
    if computed != envelope["payload_hash"]:
        raise Rejected("hash", 422, "payload_hash does not match the canonical logs")
    return canon_events, computed


def check_key(envelope: dict, trusted_fingerprint: str) -> None:
    """Check 4. The key in the envelope is NOT an authority: only its fingerprint is compared."""
    try:
        fingerprint = hklib.key_fingerprint(envelope["public_key"])
    except ValueError:
        raise Rejected("key", 403, "public key is not valid base64") from None
    if not trusted_fingerprint or not hmac.compare_digest(fingerprint, trusted_fingerprint):
        raise Rejected("key", 403, "public key is not the trusted generator key")


def check_signature(public_key: ec.EllipticCurvePublicKey, canon_events: list[bytes], signature_b64: str) -> None:
    """Check 5. ECDSA P-256 / SHA-256 over the canonical `logs` bytes (same as hklib.verify_signature)."""
    import base64

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    payload = b"[" + b",".join(canon_events) + b"]"
    try:
        public_key.verify(base64.b64decode(signature_b64, validate=True), payload, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Rejected("signature", 403, "invalid ECDSA signature") from None


def check_clock(envelope: dict, now: datetime | None = None) -> datetime:
    """Check 6. created_at must be within 120 s of the server clock (past or future)."""
    created = parse_datetime(envelope["created_at"])
    now = now or datetime.now(timezone.utc)
    if created is None or abs((now - created).total_seconds()) > CLOCK_SKEW_SECONDS:
        raise Rejected("clock", 422, "created_at is more than 120 s away from the server clock")
    return created


# --- after the 7 checks: cleaning ------------------------------------------------------

class Pseudonymizer:
    """HMAC-SHA256 pseudonyms (hklib.pseudonym), with a small cache: the same IPs come back often."""

    def __init__(self, hmac_key: str, size: int = 100_000):
        self.key = hmac_key
        self.size = size
        self.cache: dict[str, str] = {}

    def __call__(self, value: str) -> str:
        hit = self.cache.get(value)
        if hit is None:
            hit = hklib.pseudonym(self.key, value)
            if len(self.cache) >= self.size:
                self.cache.clear()
            self.cache[value] = hit
        return hit


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?<![\w:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{0,4}::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{0,4})(?![\w:])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def scrub_identifiers(text: str, own_values: tuple[str, ...]) -> str:
    """Remove direct identifiers that may hide inside free text.

    The event's own src_ip, dst_ip, subject_id and actor are replaced by a neutral marker, and so
    is any other IP address or e-mail address. This keeps `content_masked` free of clear identifiers.
    """
    if not text:
        return text
    for value in own_values:
        if len(value) >= 3 and value in text:
            text = text.replace(value, "[REDACTED:id]")
    if "@" in text:
        text = EMAIL_RE.sub("[REDACTED:email]", text)
    if "." in text:
        text = IPV4_RE.sub("[REDACTED:ip]", text)
    if "::" in text or text.count(":") >= 7:
        text = IPV6_RE.sub("[REDACTED:ip]", text)
    return text


NULL = "\\N"


def copy_text(value) -> str:
    """One field in PostgreSQL COPY text format (NULL, escapes; NUL bytes are not allowed in text)."""
    if value is None:
        return "\\N"
    value = str(value)
    if "\\" in value or "\n" in value or "\r" in value or "\t" in value or "\x00" in value:
        value = (value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
                 .replace("\t", "\\t").replace("\x00", "\uFFFD"))
    return value


@dataclass
class CleanResult:
    archive_events: list[dict]       # what goes (as JSON) into the archived object
    copy_data: bytes                 # the rows for the `events` table, in COPY text format
    subjects: set[str]               # subject pseudonyms seen in the batch
    redactions: Counter              # secrets masked, by kind


def clean_events(batch: Batch, batch_id: str, pseudo: Pseudonymizer, redactor: CachedRedactor,
                 aead_for_subject) -> CleanResult:
    """Minimise, pseudonymise, mask secrets and encrypt personal data per subject.

    `aead_for_subject(subject_pseudo)` returns the AESGCM object of the subject's data key,
    or None when the subject was erased (then personal data is simply not kept).
    """
    archive_events: list[dict] = []
    lines: list[str] = []
    subjects: set[str] = set()
    redactions: Counter = Counter()
    for index, (event, leaf) in enumerate(zip(batch.envelope["logs"], batch.leaves)):
        subject = pseudo(event["subject_id"])
        subjects.add(subject)
        own = (event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"])
        free_text, found_text = redactor(event["free_text"])
        action, found_action = redactor(event["action"])
        if found_text:
            redactions.update(found_text)
        if found_action:
            redactions.update(found_action)
        free_text = scrub_identifiers(free_text, own)
        action = scrub_identifiers(action, own)
        src, dst, actor = pseudo(event["src_ip"]), pseudo(event["dst_ip"]), pseudo(event["actor"])
        aead = aead_for_subject(subject)
        leaf_hex = leaf.hex()
        if aead is not None:
            personal = {"src_ip": event["src_ip"], "dst_ip": event["dst_ip"], "subject_id": event["subject_id"],
                        "actor": event["actor"], "free_text": free_text}
            sealed = seal(aead, personal, event["log_id"])
            content = free_text
        else:  # subject already erased: keep the security facts, not the personal data
            sealed = content = src = dst = actor = None
        archive_events.append({
            "leaf_index": index, "leaf_hash": leaf_hex, "log_id": event["log_id"], "timestamp": event["timestamp"],
            "source_type": event["source_type"], "source_node": event["source_node"], "action": action,
            "status": event["status"], "event_type": event["event_type"], "src_ip_pseudo": src,
            "dst_ip_pseudo": dst, "subject_pseudo": subject, "actor_pseudo": actor, "sealed": sealed,
        })
        # log_id, timestamp, source_type, event_type, status were validated (uuid, RFC 3339, enums, int)
        # and the pseudonyms are hex: only the free strings need COPY escaping.
        lines.append(f"{event['log_id']}\t{batch_id}\t{event['timestamp']}\t{event['source_type']}\t"
                     f"{copy_text(event['source_node'])}\t{src or NULL}\t{dst or NULL}\t{subject}\t"
                     f"{actor or NULL}\t{copy_text(action)}\t{event['status']}\t{event['event_type']}\t"
                     f"{copy_text(content)}\t{index}\t{leaf_hex}")
    copy_data = ("\n".join(lines) + "\n").encode("utf-8")
    return CleanResult(archive_events, copy_data, subjects, redactions)


def build_archive_object(batch: Batch, archive_events: list[dict], key_fingerprint: str,
                         digest_bits: int) -> bytes:
    """The archived object: the CLEANED batch (never the batch as received)."""
    env = batch.envelope
    document = {
        "format": ARCHIVE_FORMAT,
        "batch_id": env["batch_id"], "created_at": env["created_at"], "source_module": env["source_module"],
        "key_fingerprint": key_fingerprint, "signature": env["signature"], "payload_hash": batch.payload_hash,
        "merkle_root": batch.merkle_root, "event_count": len(archive_events),
        "pow": {"challenge": env["pow_challenge"], "nonce": env["pow_nonce"], "announced_bits": env["pow_difficulty"],
                "digest_bits": digest_bits},
        "encryption": {"algorithm": "AES-256-GCM", "key": "per subject (subject_keys)", "aad": "log_id"},
        "events": archive_events,
    }
    return hklib.canonical_json(document)


def build_manifest(batch: Batch, object_key: str, object_sha256: str, previous_hash: str,
                   current_hash: str, seq: int) -> bytes:
    """Manifest stored next to the object in N2 and N3 (WORM): enough to verify N1 without N1."""
    env = batch.envelope
    document = {
        "format": MANIFEST_FORMAT, "batch_id": env["batch_id"], "object_key": object_key,
        "object_sha256": object_sha256, "payload_hash": batch.payload_hash, "merkle_root": batch.merkle_root,
        "leaves": [leaf.hex() for leaf in batch.leaves], "created_at": env["created_at"],
        "source_module": env["source_module"], "custody": {"seq": seq, "previous_hash": previous_hash,
                                                            "current_hash": current_hash},
    }
    return hklib.canonical_json(document)
