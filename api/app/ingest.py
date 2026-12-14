"""POST /ingest/batch: the 7 checks in order, then one database transaction.

Split of the work:
  * worker.process_batch (another process): parse, structure, hash, key, signature, clock,
    cleaning, encryption, archived object. It also returns how many leading zero bits the PoW has.
  * here (the web process): the proof-of-work window (shared by all requests), the replay check,
    the database transaction, the rejection records and the metrics.
The order of the checks seen by the client is exactly the one of SUJET.md: if a batch fails
several checks, the code of the FIRST failed check is returned.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict, deque

import psycopg
from psycopg.types.json import Jsonb

from . import hklib
from .config import DB_WRITERS, NODES, POW_BITS_HIGH, POW_BITS_NORMAL, POW_THRESHOLD_EVENTS, POW_WINDOW_SECONDS
from .metrics import metrics
from .storage import Job, build_manifest, object_key

log = logging.getLogger("hk.ingest")

COPY_SQL = ("COPY events (log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,"
            " subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash)"
            " FROM STDIN")
INSERT_CUSTODY = (
    "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash,"
    " merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, pow_difficulty, storage)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, %s) RETURNING seq, received_at")


class PowWindow:
    """Events received during the last 1 000 ms (sliding window), and the difficulty it implies."""

    def __init__(self):
        self.items: deque[tuple[float, int]] = deque()
        self.total = 0

    def _prune(self, now: float) -> None:
        while self.items and self.items[0][0] <= now - POW_WINDOW_SECONDS:
            self.total -= self.items.popleft()[1]

    def required_bits(self) -> int:
        return POW_BITS_HIGH if self.total > POW_THRESHOLD_EVENTS else POW_BITS_NORMAL

    def add(self, count: int) -> int:
        """Count a batch, then return the difficulty required for it (current batch included)."""
        now = time.monotonic()
        self._prune(now)
        self.items.append((now, count))
        self.total += count
        self.publish()
        return self.required_bits()

    def tick(self) -> None:
        self._prune(time.monotonic())
        self.publish()

    def publish(self) -> None:
        metrics.pow_window_events.set(self.total)
        metrics.pow_difficulty.set(self.required_bits())


class Rejection(Exception):
    def __init__(self, cause: str, code: int, detail: str):
        super().__init__(detail)
        self.cause, self.code, self.detail = cause, code, detail


class IngestService:
    def __init__(self, app_state):
        self.state = app_state
        self.db = app_state.db
        self.window = PowWindow()
        self.chain_lock = asyncio.Lock()     # one custody link at a time: no branch possible
        # A few COPYs at a time: the hot base has 1 CPU; more parallel writers only make it throttle.
        self.writers = asyncio.Semaphore(DB_WRITERS)
        self.head: str | None = None         # current_hash of the last custody link
        self.in_flight: set[str] = set()     # batch_ids being written right now
        self.recent: OrderedDict[str, None] = OrderedDict()   # batch_ids accepted recently (fast replay check)
        self.erased: set[str] = set()        # erased subject pseudonyms (loaded at start)

    async def load_state(self) -> None:
        async with self.db.connection() as conn:
            cur = await conn.execute("SELECT subject_pseudo FROM subject_keys WHERE wrapped_key IS NULL")
            self.erased = {row[0] for row in await cur.fetchall()}

    # --- rejections ----------------------------------------------------------------------
    async def reject(self, cause: str, code: int, detail: str, batch_id, source_module: str, client_ip: str,
                     _after_pow: bool = True) -> tuple[int, dict]:
        sender = hklib.pseudonym(self.state.settings.hmac_key, f"{source_module}|{client_ip}")
        try:
            async with self.db.connection() as conn:
                await conn.execute(
                    "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
                    (batch_id, sender, cause, code))
        except Exception as exc:  # noqa: BLE001 - the answer to the client must not become a 5xx
            log.warning("rejection record not written: %s", type(exc).__name__)
        metrics.rejections.labels(cause=cause).inc()
        metrics.batches.labels(result="rejected").inc()
        if cause == "pow":
            metrics.pow_validations.labels(result="rejected").inc()
        return code, {"status": "rejected", "cause": cause, "detail": detail, "batch_id": batch_id}

    # --- main entry ----------------------------------------------------------------------
    async def handle(self, body: bytes, client_ip: str, received: float) -> tuple[int, dict]:
        loop = asyncio.get_running_loop()
        pool = self.state.process_pool
        from . import worker
        hint = self.window.required_bits()
        result = await loop.run_in_executor(pool, worker.process_batch, body, hint)
        count = result.get("n", 0)
        metrics.logs_received.inc(count)
        batch_id, source = result.get("batch_id"), result.get("source_module", "")

        error = result.get("error")
        if error and error[0] == "structure":
            return await self.reject(*error, batch_id, source, client_ip, False)

        # check 2: the window counts this batch, then gives the required difficulty
        required = self.window.add(count)
        if result["pow_bits"] < required:
            return await self.reject("pow", 429, f"proof of work below {required} bits", batch_id, source,
                                     client_ip, True)
        metrics.pow_validations.labels(result="accepted").inc()
        if result.get("skipped"):   # the window went down meanwhile: do the remaining checks now
            result = await loop.run_in_executor(pool, worker.process_batch, body, 0)
            error = result.get("error")
        if error:
            return await self.reject(*error, batch_id, source, client_ip, True)

        # check 7: replay (fast path in memory, then the UNIQUE constraint of custody)
        if batch_id in self.in_flight or batch_id in self.recent:
            return await self.reject("replay", 409, "batch_id already accepted", batch_id, source, client_ip, True)
        self.in_flight.add(batch_id)
        spool = self.state.spool
        try:
            await asyncio.to_thread(spool.write, batch_id, "archive", result["archive"])
            try:
                custody = await self._commit(result)
            except Rejection as rej:
                await asyncio.to_thread(spool.delete, batch_id)
                return await self.reject(rej.cause, rej.code, rej.detail, batch_id, source, client_ip, True)
            except Exception:
                await asyncio.to_thread(spool.delete, batch_id)
                raise
        finally:
            self.in_flight.discard(batch_id)

        metrics.ingestion_seconds.observe(time.perf_counter() - received)
        metrics.logs_accepted.inc(count)
        metrics.batches.labels(result="accepted").inc()
        for kind, number in result["redactions"].items():
            metrics.secret_redactions.labels(kind=kind).inc(number)
        self.recent[batch_id] = None
        while len(self.recent) > 50_000:
            self.recent.popitem(last=False)

        manifest = build_manifest(batch_id, custody, result["leaves"], result["archive_sha256"])
        await asyncio.to_thread(spool.write, batch_id, "manifest", manifest)
        self.state.replicator.submit(Job(batch_id, result["archive_sha256"], result["archive_md5"],
                                         result["archive"], manifest))
        return 202, {"status": "accepted", "batch_id": batch_id, "events": count,
                     "merkle_root": result["merkle_root"], "custody_seq": custody["seq"],
                     "custody_hash": custody["current_hash"]}

    async def _read_head(self, conn) -> str:
        cur = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
        row = await cur.fetchone()
        return row[0] if row else hklib.GENESIS_HASH

    async def _commit(self, r: dict) -> dict:
        """COPY the events, then (one batch at a time) add the custody link and COMMIT."""
        batch_id = r["batch_id"]
        storage = {node: {"key": object_key(batch_id), "sha256": r["archive_sha256"], "etag": r["archive_md5"]}
                   for node in NODES}
        async with self.writers, self.db.connection() as conn:
            async with conn.cursor() as cur:
                async with cur.copy(COPY_SQL) as copy:
                    await copy.write(r["copy_data"])
            async with self.chain_lock:
                erased = self.erased.intersection(r["subjects"])
                if erased:  # erased while this batch was being prepared: drop its personal fields
                    await conn.execute(
                        "UPDATE events SET src_ip_pseudo = NULL, dst_ip_pseudo = NULL, actor_pseudo = NULL,"
                        " content_masked = NULL WHERE batch_id = %s AND subject_pseudo = ANY(%s)",
                        (batch_id, list(erased)))
                if self.head is None:
                    self.head = await self._read_head(conn)
                previous = self.head
                current = hklib.custody_hash(previous, batch_id, r["payload_hash"], r["merkle_root"],
                                             r["created_at"], r["source_module"], r["pow_nonce"],
                                             r["pow_difficulty"])
                try:
                    cur = await conn.execute(INSERT_CUSTODY, (
                        batch_id, r["source_module"], r["key_fingerprint"], r["created_at"], r["n"],
                        r["payload_hash"], r["merkle_root"], previous, current, r["pow_nonce"],
                        r["pow_difficulty"], Jsonb(storage)))
                    seq, received_at = await cur.fetchone()
                    await conn.commit()
                except psycopg.errors.UniqueViolation as exc:
                    await conn.rollback()
                    constraint = getattr(exc.diag, "constraint_name", "") or ""
                    if "batch_id" in constraint:
                        raise Rejection("replay", 409, "batch_id already accepted") from None
                    self.head = None   # someone else moved the head (should not happen): read it again
                    raise
                self.head = current
        return {"seq": seq, "received_at": received_at, "previous_hash": previous, "current_hash": current,
                "payload_hash": r["payload_hash"], "merkle_root": r["merkle_root"], "created_at": r["created_at"],
                "source_module": r["source_module"]}
