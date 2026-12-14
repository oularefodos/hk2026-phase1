"""Integrity checker and automatic repair (SUJET.md part 4).

Every HK_INTEGRITY_INTERVAL_SECONDS (10 s at most) one pass runs:
  1. List the N1 objects (one cheap request per 1 000 objects) and compare each ETag with the one
     recorded in custody at write time. A changed or missing object becomes a suspect.
  2. Read again (GET + SHA-256) every suspect, the newest objects and a few older ones in turn.
     The expected SHA-256 comes from custody (written in the same transaction as the batch),
     never from N1: changing an N1 object AND the hash stored next to it does not fool us.
  3. A corrupt object opens an incident (integrity_incidents + audit_log), is copied again from
     N2 (or N3) after checking that copy against custody, then the incident is closed.
  4. Missing copies on N2/N3 (node was down) are queued again (catch-up).
  5. The custody chain and the audit chain are recomputed: hk_chain_valid{chain}.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import hklib
from .config import BUCKET
from .metrics import metrics
from .storage import Job, object_key

log = logging.getLogger("hk.integrity")

NEW_OBJECTS_PER_PASS = 60      # newest objects fully re-read each pass
OLD_OBJECTS_PER_PASS = 20      # older objects fully re-read each pass, in turn
GRACE_SECONDS = 5              # a batch younger than this may still be on its way to N1
MARK_EVERY_SECONDS = 60        # custody.last_verified_at is refreshed at most once a minute per link
FULL_CHAIN_EVERY = 6           # full custody chain recomputation every 6 passes (else only the new links)


def _utc(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class IntegrityChecker:
    def __init__(self, state):
        self.state = state
        self.db = state.db
        self.lock = asyncio.Lock()
        self.expected: OrderedDict[str, dict] = OrderedDict()   # batch_id -> {seq, sha256, etag, at}
        self.last_seq = 0
        self.deep_done: set[str] = set()      # objects fully re-read at least once
        self.rotation = 0                     # position of the "older objects" round
        self.marked: dict[str, float] = {}    # batch_id -> last time last_verified_at was written
        self.passes = 0
        self.chain_tail = (0, hklib.GENESIS_HASH)   # last custody link already proven
        self.custody_chain_ok: bool | None = None
        self.audit_chain_ok: bool | None = None
        self.last_pass: dict = {}
        self.n1_listing = {"count": 0, "size": 0, "at": None}

    # --- helpers ---------------------------------------------------------------------------
    async def _load_new_links(self) -> None:
        async with self.db.connection() as conn:
            cur = await conn.execute(
                "SELECT seq, batch_id::text, storage->'n1'->>'sha256', storage->'n1'->>'etag', received_at"
                " FROM custody WHERE seq > %s ORDER BY seq", (self.last_seq,))
            for seq, batch_id, sha, etag, received_at in await cur.fetchall():
                self.expected[batch_id] = {"seq": seq, "sha256": sha, "etag": etag, "at": received_at.timestamp()}
                self.last_seq = seq

    def _list_n1(self) -> dict[str, tuple[str, int]]:
        client = self.state.replicator.clients["n1"]
        listing = {}
        for obj in client.list_objects(BUCKET, prefix="batches/", recursive=True):
            listing[obj.object_name] = (obj.etag.strip('"') if obj.etag else "", obj.size or 0)
        return listing

    def _read_sha(self, node: str, batch_id: str, version_id: str | None = None) -> tuple[str | None, bytes | None]:
        client = self.state.replicator.clients[node]
        try:
            response = client.get_object(BUCKET, object_key(batch_id), version_id=version_id)
            data = response.read()
            response.close()
            response.release_conn()
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "code", "") in ("NoSuchKey", "NoSuchVersion"):
                return "missing", None
            return None, None
        return hklib.sha256_hex(data), data

    # --- one pass ----------------------------------------------------------------------------
    async def run_pass(self, reason: str = "schedule") -> dict:
        async with self.lock:
            started = time.perf_counter()
            await self._load_new_links()
            replicator = self.state.replicator
            report = {"reason": reason, "listed": 0, "reread": 0, "corrupt": 0, "repaired": 0, "requeued": 0}
            now = time.time()
            suspects: list[str] = []
            listing = None
            if replicator.healthy["n1"]:
                try:
                    listing = await asyncio.to_thread(self._list_n1)
                except Exception as exc:  # noqa: BLE001
                    log.warning("N1 listing failed: %s", type(exc).__name__)
            n1_pending = replicator.pending["n1"].keys() | replicator.backlog["n1"].keys()
            if listing is not None:
                report["listed"] = len(listing)
                self.n1_listing = {"count": len(listing), "size": sum(size for _, size in listing.values()),
                                   "at": datetime.now(timezone.utc)}
                for batch_id, info in self.expected.items():
                    if now - info["at"] < GRACE_SECONDS or batch_id in n1_pending:
                        continue
                    found = listing.get(object_key(batch_id))
                    if found is None or found[0] != info["etag"]:
                        suspects.append(batch_id)

            # full re-reads: suspects, then the newest objects, then a few older ones in turn
            ids = list(self.expected.keys())
            settled = [b for b in ids if now - self.expected[b]["at"] >= GRACE_SECONDS and b not in n1_pending]
            newest = [b for b in reversed(settled) if b not in self.deep_done][:NEW_OBJECTS_PER_PASS]
            older = []
            if settled:
                for _ in range(min(OLD_OBJECTS_PER_PASS, len(settled))):
                    self.rotation = (self.rotation + 1) % len(settled)
                    older.append(settled[self.rotation])
            to_read = list(OrderedDict.fromkeys(suspects + newest + older))
            corrupt: list[tuple[str, str | None]] = []
            verified_ok: list[str] = []
            if replicator.healthy["n1"]:
                results = await asyncio.gather(*(asyncio.to_thread(self._read_sha, "n1", b) for b in to_read))
                for batch_id, (sha, _) in zip(to_read, results):
                    if sha is None:      # N1 did not answer: not a corruption
                        continue
                    metrics.integrity_objects_verified.inc()
                    report["reread"] += 1
                    if sha == self.expected[batch_id]["sha256"]:
                        self.deep_done.add(batch_id)
                        verified_ok.append(batch_id)
                    else:
                        corrupt.append((batch_id, None if sha == "missing" else sha))
            if listing is not None:
                bad = {b for b, _ in corrupt}
                verified_ok = list(OrderedDict.fromkeys(verified_ok + [b for b in settled if b not in bad
                                                                       and b not in suspects]))
            for batch_id, found in corrupt:
                report["corrupt"] += 1
                if await self._repair(batch_id, found):
                    report["repaired"] += 1
            await self._mark_verified(verified_ok)
            report["requeued"] = await self._catch_up()
            await self._verify_chains()
            duration = time.perf_counter() - started
            metrics.integrity_verification_seconds.observe(duration)
            metrics.integrity_last_verification.set(time.time())
            self.passes += 1
            report["duration_seconds"] = round(duration, 3)
            report["finished_at"] = _utc(datetime.now(timezone.utc))
            self.last_pass = report
            return report

    async def _mark_verified(self, batch_ids: list[str]) -> None:
        now = time.monotonic()
        due = [b for b in batch_ids if now - self.marked.get(b, -1e9) > MARK_EVERY_SECONDS]
        if not due:
            return
        async with self.db.connection() as conn:
            await conn.execute(
                "UPDATE custody SET last_verified_at = now(),"
                " integrity_status = CASE WHEN integrity_status IN ('pending', 'corrupt', 'failed') THEN 'valid'"
                " ELSE integrity_status END WHERE batch_id = ANY(%s::uuid[])", (due,))
        for batch_id in due:
            self.marked[batch_id] = now

    async def _repair(self, batch_id: str, found_sha: str | None) -> bool:
        info = self.expected[batch_id]
        expected = info["sha256"]
        audit = self.state.audit
        async with self.db.connection() as conn:
            cur = await conn.execute(
                "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256)"
                " VALUES (%s, 'n1', %s, %s, %s) RETURNING id", (batch_id, object_key(batch_id), expected, found_sha))
            incident_id = (await cur.fetchone())[0]
            await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,))
        metrics.integrity_incidents.inc()
        await audit.write("integrity_incident", "failed", role="system", details={
            "incident_id": incident_id, "batch_id": batch_id, "node": "n1", "expected_sha256": expected,
            "found_sha256": found_sha or "missing"})
        log.warning("integrity incident %s: N1 copy of batch %s differs from custody", incident_id, batch_id)

        # find a clean copy: N2 first (the version written by us), then N3
        clean, source = None, None
        async with self.db.connection() as conn:
            cur = await conn.execute("SELECT storage FROM custody WHERE batch_id = %s", (batch_id,))
            storage = (await cur.fetchone())[0]
        for node in ("n2", "n3"):
            for version in (storage.get(node, {}).get("version_id"), None):
                sha, data = await asyncio.to_thread(self._read_sha, node, batch_id, version)
                if sha == expected:
                    clean, source = data, node
                    break
            if clean is not None:
                break
        restored = False
        if clean is not None:
            replicator = self.state.replicator
            try:
                result = await asyncio.to_thread(replicator._put, "n1", object_key(batch_id), clean, expected)
                sha, _ = await asyncio.to_thread(self._read_sha, "n1", batch_id)
                restored = sha == expected
            except Exception as exc:  # noqa: BLE001
                log.warning("repair write failed: %s", type(exc).__name__)
        async with self.db.connection() as conn:
            if restored:
                entry = dict(storage.get("n1", {}), version_id=result.version_id,
                             written_at=_utc(datetime.now(timezone.utc)))
                await conn.execute(
                    "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() WHERE id = %s",
                    (incident_id,))
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'restored', last_verified_at = now(),"
                    " storage = storage || %s WHERE batch_id = %s", (Jsonb({"n1": entry}), batch_id))
            else:
                await conn.execute(
                    "UPDATE integrity_incidents SET status = 'failed', resolved_at = now() WHERE id = %s",
                    (incident_id,))
                await conn.execute("UPDATE custody SET integrity_status = 'failed' WHERE batch_id = %s", (batch_id,))
        if restored:
            metrics.restorations.labels(source=source, target="n1").inc()
            self.deep_done.add(batch_id)
            self.marked[batch_id] = time.monotonic()
        await audit.write("restore", "success" if restored else "failed", role="system", details={
            "incident_id": incident_id, "batch_id": batch_id, "source": source or "none", "target": "n1",
            "sha256": expected})
        return restored

    async def _catch_up(self) -> int:
        """Copies still missing on a node (e.g. N2 was stopped) and not already queued: queue them."""
        replicator = self.state.replicator
        async with self.db.connection() as conn:
            cur = await conn.execute(
                "SELECT batch_id::text, storage FROM custody WHERE received_at < now() - interval '30 seconds'"
                " AND (storage->'n1'->>'version_id' IS NULL OR storage->'n2'->>'version_id' IS NULL"
                " OR storage->'n3'->>'version_id' IS NULL) ORDER BY seq LIMIT 2000")
            rows = await cur.fetchall()
        queued = 0
        for batch_id, storage in rows:
            missing = [node for node in ("n1", "n2", "n3") if not storage.get(node, {}).get("version_id")]
            busy = replicator.is_pending(batch_id)
            to_copy = [node for node in missing if node not in busy and replicator.healthy[node]]
            if to_copy:
                sha = storage["n1"]["sha256"]
                replicator.submit(Job(batch_id, sha, storage["n1"].get("etag", "")), nodes=to_copy)
                queued += 1
        return queued

    async def _verify_chains(self) -> None:
        full = self.passes % FULL_CHAIN_EVERY == 0 or self.custody_chain_ok is not True
        start_seq, previous = (0, hklib.GENESIS_HASH) if full else self.chain_tail
        async with self.db.connection() as conn:
            cur = await conn.execute(
                "SELECT seq, batch_id::text, payload_hash, merkle_root, created_at, source_module, pow_nonce,"
                " pow_difficulty, previous_hash, current_hash FROM custody WHERE seq > %s ORDER BY seq",
                (start_seq,))
            rows = await cur.fetchall()

        def check() -> tuple[bool, tuple[int, str]]:
            prev, tail = previous, (start_seq, previous)
            for seq, batch_id, payload, root, created, source, nonce, difficulty, prev_hash, current in rows:
                if prev_hash != prev or hklib.custody_hash(prev, batch_id, payload, root, created, source,
                                                           nonce, difficulty) != current:
                    return False, tail
                prev, tail = current, (seq, current)
            return True, tail

        ok, tail = await asyncio.to_thread(check)
        self.custody_chain_ok = ok
        if ok:
            self.chain_tail = tail
        metrics.chain_valid.labels(chain="custody").set(1 if ok else 0)
        try:
            audit_ok, _ = await self.state.audit.verify()
        except Exception:  # noqa: BLE001
            audit_ok = False
        self.audit_chain_ok = audit_ok
        metrics.chain_valid.labels(chain="audit").set(1 if audit_ok else 0)

    async def loop(self) -> None:
        interval = self.state.settings.verify_interval_s
        while True:
            started = time.monotonic()
            try:
                await self.run_pass()
            except Exception as exc:  # noqa: BLE001 - never stop the checker
                log.warning("integrity pass failed: %s", exc)
            await asyncio.sleep(max(0.5, interval - (time.monotonic() - started)))
