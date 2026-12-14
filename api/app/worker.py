"""CPU work of one batch, run in a separate process (a small process pool).

Why a process pool? Python runs one thread of Python code at a time. One batch of 500 events costs
about 20 ms of CPU (JSON, hashes, signature, cleaning, encryption). At 15 000 events/s that is 30
batches per second, so the web process would be busy almost all the time. With a pool, the web
process only receives requests, keeps the proof-of-work window, writes to the database and answers;
the heavy work runs in parallel in 2 other processes (like "background workers" in a web app).

`process_batch` returns a small dict. The web process then applies the checks that need shared
state (proof-of-work window, replay) and writes everything.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import crypto, hklib, pipeline
from .config import Settings
from .redaction import CachedRedactor

# Per-process state, created once by `init_worker`.
_state: dict = {}


def init_worker(erase_generation) -> None:
    settings = Settings()
    _state.update(
        settings=settings,
        pseudo=pipeline.Pseudonymizer(settings.hmac_key),
        redactor=CachedRedactor(),
        kek=crypto.derive_kek(settings.master_key),
        keys={},                      # subject pseudonym -> AESGCM (or None when erased)
        public_keys={},               # base64 key -> loaded key object (only the trusted one is cached)
        db=None,
        erase_generation=erase_generation,
        seen_generation=erase_generation.value,
    )


def _db():
    """Small synchronous connection, only to read or create subject keys."""
    import psycopg
    conn = _state["db"]
    if conn is None or conn.closed:
        conn = psycopg.connect(**_state["settings"].db_conninfo, autocommit=True, connect_timeout=3)
        _state["db"] = conn
    return conn


def _load_subject_keys(subjects: set[str]) -> None:
    """Make sure every subject of the batch has a data key in the cache (create it if new)."""
    # an erasure happened somewhere: forget every cached key, they are read again from the database
    generation = _state["erase_generation"].value
    if generation != _state["seen_generation"]:
        _state["keys"].clear()
        _state["seen_generation"] = generation
    keys = _state["keys"]
    missing = [s for s in subjects if s not in keys]
    if not missing:
        return
    kek = _state["kek"]
    try:
        conn = _db()
        rows = conn.execute("SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                            (missing,)).fetchall()
        found = {subject: wrapped for subject, wrapped in rows}
        new = [s for s in missing if s not in found]
        if new:
            wrapped_new = {s: crypto.wrap_dek(kek, crypto.new_dek(), s) for s in new}
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    list(wrapped_new.items()))
            # read back: if another process created the same subject at the same time, its key wins
            rows = conn.execute("SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                                (new,)).fetchall()
            found.update({subject: wrapped for subject, wrapped in rows})
    except Exception:
        _state["db"] = None
        raise
    for subject in missing:
        wrapped = found.get(subject)
        keys[subject] = None if wrapped is None else AESGCM(crypto.unwrap_dek(kek, bytes(wrapped), subject))
    if len(keys) > 200_000:  # bounded memory
        keys.clear()


def _summary(envelope) -> dict:
    """Best-effort batch_id and source_module, only for the rejection record."""
    if not isinstance(envelope, dict):
        return {"batch_id": None, "source_module": ""}
    batch_id = envelope.get("batch_id")
    source = envelope.get("source_module")
    return {"batch_id": batch_id if isinstance(batch_id, str) and pipeline_uuid(batch_id) else None,
            "source_module": source[:64] if isinstance(source, str) else ""}


def pipeline_uuid(value: str) -> bool:
    from .schema import UUID_RE
    return bool(UUID_RE.match(value))


def process_batch(body: bytes, skip_below_bits: int) -> dict:
    """Checks 1, 3, 4, 5, 6 and the cleaning. Check 2 (PoW) needs the shared window: we only
    return the number of leading zero bits; the web process compares it with the required value.
    When the PoW is below `skip_below_bits` the batch will be refused anyway, so we stop early."""
    settings: Settings = _state["settings"]
    import json
    try:
        envelope = pipeline.parse_and_check_structure(body)
    except pipeline.Rejected as rej:
        try:
            raw = json.loads(body)
        except Exception:  # noqa: BLE001
            raw = None
        count = len(raw["logs"]) if isinstance(raw, dict) and isinstance(raw.get("logs"), list) else 0
        return {"error": ("structure", 422, rej.detail), "n": count, **_summary(raw)}

    result = {"n": len(envelope["logs"]), "batch_id": envelope["batch_id"],
              "source_module": envelope["source_module"]}
    bits = hklib.leading_zero_bits(hklib.pow_digest(envelope["pow_challenge"], envelope["payload_hash"],
                                                    envelope["pow_nonce"]))
    result["pow_bits"] = bits
    if bits < skip_below_bits:
        result["skipped"] = True
        return result
    try:
        canon_events, payload_hash = pipeline.check_hash(envelope)
        pipeline.check_key(envelope, settings.generator_key_fingerprint)
        key_b64 = envelope["public_key"]
        public_key = _state["public_keys"].get(key_b64)
        if public_key is None:
            try:
                public_key = hklib.load_public_key(key_b64)
            except Exception:  # noqa: BLE001 - right fingerprint but not a usable P-256 key
                raise pipeline.Rejected("signature", 403, "public key cannot be loaded") from None
            _state["public_keys"][key_b64] = public_key
        pipeline.check_signature(public_key, canon_events, envelope["signature"])
        created = pipeline.check_clock(envelope, datetime.now(timezone.utc))
    except pipeline.Rejected as rej:
        result["error"] = (rej.cause, rej.http_code, rej.detail)
        return result

    leaves = [hashlib.sha256(c).digest() for c in canon_events]
    batch = pipeline.Batch(envelope, canon_events, payload_hash, created, leaves, hklib.merkle_root(leaves))
    pseudo = _state["pseudo"]
    subjects = {pseudo(event["subject_id"]) for event in envelope["logs"]}
    _load_subject_keys(subjects)
    keys = _state["keys"]
    cleaned = pipeline.clean_events(batch, envelope["batch_id"], pseudo, _state["redactor"], keys.get)
    archive = pipeline.build_archive_object(batch, cleaned.archive_events, settings.generator_key_fingerprint,
                                            digest_bits=bits)
    result.update(
        ok=True,
        created_at=envelope["created_at"],
        payload_hash=payload_hash,
        merkle_root=batch.merkle_root,
        pow_nonce=envelope["pow_nonce"],
        pow_difficulty=envelope["pow_difficulty"],
        key_fingerprint=settings.generator_key_fingerprint,
        leaves=[leaf.hex() for leaf in leaves],
        subjects=sorted(cleaned.subjects),
        redactions=dict(cleaned.redactions),
        copy_data=cleaned.copy_data,
        archive=archive,
        archive_sha256=hashlib.sha256(archive).hexdigest(),
        archive_md5=hashlib.md5(archive).hexdigest(),  # noqa: S324 - equals the MinIO ETag, used to spot changes
    )
    return result
