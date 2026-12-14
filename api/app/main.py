"""API HK 2026 « Chronique de confiance » - team solution.

Started from the organisers' starter file (same metrics, same /health and /metrics). The work is
split in small modules (web analogy: controller = this file, services = the other modules):

  config.py      environment variables (names of .env.example only) and documented limits
  schema.py      check 1, structure (hand-written validator of the two JSON schemas)
  pipeline.py    checks 3 to 6, cleaning (pseudonyms, secret masking, encryption), archive object
  worker.py      the CPU work of one batch, run in a small process pool
  ingest.py      POST /ingest/batch: PoW window, replay, custody chain, one transaction per batch
  storage.py     copies to N1/N2/N3, spool, backlog when a node is down
  integrity.py   checker every <= 10 s, automatic repair from N2, chain recomputation
  audit.py       chained audit log
  forensics.py   forensic search, crypto-erasure, audit access
  metrics.py     the Prometheus metrics (names unchanged)
"""

from __future__ import annotations

import asyncio
import logging
import multiprocessing
import os
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio.commonconfig import COMPLIANCE
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from . import worker
from .audit import AuditLog
from .config import BUCKET, MAX_BODY_BYTES, NODES, Settings
from .forensics import ForensicState, router as forensics_router
from .ingest import IngestService
from .integrity import IntegrityChecker
from .metrics import init_label_sets, metrics
from .storage import Job, Replicator, Spool, build_manifest, make_client

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("hk.api")


def _utc(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def cpu_quota() -> float:
    """CPU limit of this container (cgroup v2 or v1), to size the process pool."""
    try:
        quota, period = open("/sys/fs/cgroup/cpu.max").read().split()
        if quota != "max":
            return int(quota) / int(period)
    except (OSError, ValueError):
        pass
    try:
        quota = int(open("/sys/fs/cgroup/cpu/cpu.cfs_quota_us").read())
        period = int(open("/sys/fs/cgroup/cpu/cpu.cfs_period_us").read())
        if quota > 0:
            return quota / period
    except (OSError, ValueError):
        pass
    return float(os.cpu_count() or 1)


# --- background tasks -------------------------------------------------------------------------

async def probe_node(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.probes[node].bucket_exists, BUCKET), timeout=2)
        state = {"status": "healthy" if ok else "degraded",
                 "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        ok, state = False, {"status": "unhealthy", "detail": type(exc).__name__}
    metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
    app.state.node_state[node] = state
    app.state.replicator.set_health(node, ok)
    if ok:
        app.state.replicator.resume_backlog(node)
    return state


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(probe_node(app, node) for node in NODES))
        await asyncio.sleep(2)


async def db_watch(app: FastAPI) -> None:
    """Every 10 s: a few counters read from the database for the dashboards (from the starter)."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - the database may restart; try again later
            pass
        await asyncio.sleep(10)


async def pow_ticker(app: FastAPI) -> None:
    """The window slides even without traffic, so the difficulty goes back to 6 after a peak."""
    while True:
        app.state.ingest.window.tick()
        await asyncio.sleep(0.1)


async def replication_flush(app: FastAPI) -> None:
    """Once per second: save the version ids of finished copies in custody.storage (one UPDATE)."""
    pending: dict[str, dict] = {}
    while True:
        await asyncio.sleep(1)
        replicator = app.state.replicator
        replicator.update_gauges()
        for batch_id, node, entry in replicator.take_done():
            pending.setdefault(batch_id, {})[node] = entry
        if not pending:
            continue
        ids = list(pending)
        patches = [Jsonb(pending[b]) for b in ids]
        try:
            async with app.state.db.connection() as conn:
                await conn.execute(
                    "UPDATE custody c SET storage = c.storage || v.patch FROM"
                    " (SELECT unnest(%s::uuid[]) AS batch_id, unnest(%s::jsonb[]) AS patch) v"
                    " WHERE c.batch_id = v.batch_id", (ids, patches))
            pending.clear()
        except Exception as exc:  # noqa: BLE001 - kept for the next second
            log.warning("custody storage update failed: %s", type(exc).__name__)


async def storage_stats(app: FastAPI) -> None:
    """Every 30 s: real object counts and sizes of N2 and N3 (N1 comes from the integrity listing)."""
    while True:
        for node in ("n2", "n3", "n1"):
            if not app.state.replicator.healthy[node]:
                continue
            client = app.state.replicator.clients[node]

            def count(client=client, node=node):
                objects = versions = size = 0
                for obj in client.list_objects(BUCKET, recursive=True, include_version=(node == "n1")):
                    versions += 1
                    if node != "n1" or obj.is_latest in (True, "true", "True"):
                        objects += 1
                        size += obj.size or 0
                lock = None
                if node != "n1":
                    try:
                        lock = client.get_object_lock_config(BUCKET).mode
                    except Exception:  # noqa: BLE001
                        lock = None
                return {"objects": objects, "versions": versions, "size": size, "lock": lock,
                        "at": datetime.now(timezone.utc)}

            try:
                app.state.stats[node] = await asyncio.to_thread(count)
            except Exception as exc:  # noqa: BLE001
                log.warning("listing %s failed: %s", node, type(exc).__name__)
        await asyncio.sleep(30)


async def recover_spool(app: FastAPI) -> None:
    """At start: finish the copies of batches committed before a crash; drop never-committed files."""
    spool, replicator = app.state.spool, app.state.replicator
    ids = await asyncio.to_thread(spool.batch_ids)
    if not ids:
        return
    async with app.state.db.connection() as conn:
        for batch_id in ids:
            cur = await conn.execute(
                "SELECT seq, payload_hash, merkle_root, created_at, source_module, previous_hash, current_hash,"
                " storage FROM custody WHERE batch_id = %s", (batch_id,))
            row = await cur.fetchone()
            if row is None:
                await asyncio.to_thread(spool.delete, batch_id)
                continue
            seq, payload, root, created, source, previous, current, storage = row
            missing = [n for n in NODES if not storage.get(n, {}).get("version_id")]
            if not missing:
                await asyncio.to_thread(spool.delete, batch_id)
                continue
            if spool.read(batch_id, "manifest") is None:
                archive = spool.read(batch_id, "archive")
                if archive is None:
                    continue
                import json
                leaves = [e["leaf_hash"] for e in json.loads(archive)["events"]]
                custody = {"seq": seq, "payload_hash": payload, "merkle_root": root, "created_at": created,
                           "source_module": source, "previous_hash": previous, "current_hash": current}
                spool.write(batch_id, "manifest", build_manifest(batch_id, custody, leaves,
                                                                 storage["n1"]["sha256"]))
            replicator.submit(Job(batch_id, storage["n1"]["sha256"], storage["n1"].get("etag", "")), nodes=missing)
    log.info("spool recovery: %d batch(es) found", len(ids))


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    state = app.state
    state.settings = settings
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=32))
    state.db = AsyncConnectionPool(kwargs=settings.db_conninfo, min_size=4, max_size=24, open=False)
    await state.db.open(wait=False)
    state.spool = Spool()
    state.replicator = Replicator(settings, state.spool)
    state.probes = {node: make_client(node, settings, read_timeout=2.0) for node in NODES}
    state.node_state = {node: {"status": "unknown"} for node in NODES}
    state.stats = {}
    state.audit = AuditLog(state.db)
    state.forensic = ForensicState()
    context = multiprocessing.get_context("spawn")
    state.erase_generation = context.Value("q", 0)
    workers = max(1, min(4, round(cpu_quota() + 0.49)))
    state.process_pool = ProcessPoolExecutor(max_workers=workers, mp_context=context,
                                             initializer=worker.init_worker, initargs=(state.erase_generation,))
    state.ingest = IngestService(state)
    state.integrity = IntegrityChecker(state)
    init_label_sets()
    metrics.build_info.labels(team=settings.team_slug).set(1)
    for attempt in range(60):   # the database may still be starting
        try:
            await state.ingest.load_state()
            break
        except Exception:  # noqa: BLE001
            await asyncio.sleep(1)
    # warm the worker processes (imports, keys) before the first batch
    await asyncio.gather(*(asyncio.get_running_loop().run_in_executor(state.process_pool, worker.process_batch,
                                                                       b"{}", 0) for _ in range(workers)))
    tasks = [asyncio.create_task(coro) for coro in (
        storage_watch(app), db_watch(app), pow_ticker(app), replication_flush(app), storage_stats(app),
        state.integrity.loop())]
    try:
        await recover_spool(app)
    except Exception as exc:  # noqa: BLE001
        log.warning("spool recovery failed: %s", exc)
    log.info("API ready (%d worker processes)", workers)
    yield
    for task in tasks:
        task.cancel()
    state.process_pool.shutdown(wait=False, cancel_futures=True)
    await state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)
app.include_router(forensics_router)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Counts each request by route (template, not the raw URL), method and HTTP code."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    start = time.perf_counter()
    try:
        async with request.app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        hot = {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        hot = {"status": "unhealthy", "detail": type(exc).__name__}
    dependencies = {"hot": hot, **{node: request.app.state.node_state[node] for node in NODES}}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": _utc(datetime.now(timezone.utc)), "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    service: IngestService = request.app.state.ingest
    client_ip = request.client.host if request.client else "unknown"
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        code, body = await service.reject("structure", 422, "body larger than 4 MiB", None, "", client_ip, False)
        return JSONResponse(body, status_code=code)
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            code, body = await service.reject("structure", 422, "body larger than 4 MiB", None, "", client_ip, False)
            return JSONResponse(body, status_code=code)
        chunks.append(chunk)
    received = time.perf_counter()   # "réception complète du lot"
    try:
        code, body = await service.handle(b"".join(chunks), client_ip, received)
    except Exception as exc:  # noqa: BLE001 - never a bare 500: say it is temporary
        log.warning("batch not stored: %s", type(exc).__name__)
        return JSONResponse({"status": "error", "detail": "temporary storage problem, please retry"},
                            status_code=503)
    return JSONResponse(body, status_code=code)


@app.get("/storage/status")
async def storage_status(request: Request):
    state = request.app.state
    nodes = {}
    for node in NODES:
        stats = state.stats.get(node, {})
        if node == "n1" and state.integrity.n1_listing["at"] is not None:
            listing = state.integrity.n1_listing
            if not stats or listing["at"] > stats["at"]:
                stats = dict(stats, objects=listing["count"], size=listing["size"], at=listing["at"])
        healthy = state.node_state[node].get("status") == "healthy"
        entry = {
            "healthy": healthy,
            "object_count": int(stats.get("objects", 0)),
            "size_bytes": int(stats.get("size", 0)),
            "replication_lag_seconds": float(state.replicator.lag_seconds(node)),
            "last_sync_at": state.replicator.last_sync[node],
            "object_lock_mode": COMPLIANCE if node != "n1" and stats.get("lock", COMPLIANCE) == COMPLIANCE else None,
            "retention_until": state.replicator.last_retention_until.get(node) if node != "n1" else None,
            "pending_objects": len(state.replicator.pending[node]) + len(state.replicator.backlog[node]),
            "counted_at": _utc(stats.get("at")),
        }
        if node == "n1":
            entry["version_count"] = int(stats.get("versions", stats.get("objects", 0)))
            entry["versioning"] = "Enabled"
        nodes[node] = entry
    return {"timestamp": _utc(datetime.now(timezone.utc)), "nodes": nodes}


def _integrity_body(state) -> dict:
    checker = state.integrity
    last = metrics.integrity_last_verification._value.get()
    return {
        "timestamp": _utc(datetime.now(timezone.utc)),
        "interval_seconds": state.settings.verify_interval_s,
        "last_verification_at": _utc(datetime.fromtimestamp(last, timezone.utc)) if last else None,
        "last_verification_age_seconds": round(time.time() - last, 3) if last else None,
        "last_pass": checker.last_pass,
        "objects_verified_total": int(metrics.integrity_objects_verified._value.get()),
        "chain_valid": {"custody": checker.custody_chain_ok, "audit": checker.audit_chain_ok},
    }


@app.get("/integrity/status")
async def integrity_status(request: Request):
    state = request.app.state
    body = _integrity_body(state)
    try:
        async with state.db.connection(timeout=2) as conn:
            cur = await conn.execute(
                "SELECT id, detected_at, batch_id::text, node, object_key, expected_sha256, found_sha256, status,"
                " resolved_at FROM integrity_incidents ORDER BY id DESC LIMIT 20")
            incidents = await cur.fetchall()
            cur = await conn.execute(
                "SELECT count(*) FILTER (WHERE status = 'open'), count(*) FILTER (WHERE status = 'restored'),"
                " count(*) FILTER (WHERE status = 'failed') FROM integrity_incidents")
            open_, restored, failed = await cur.fetchone()
    except Exception:  # noqa: BLE001
        incidents, open_, restored, failed = [], None, None, None
    body["incidents"] = {"open": open_, "restored": restored, "failed": failed, "recent": [
        {"id": i[0], "detected_at": _utc(i[1]), "batch_id": i[2], "node": i[3], "object_key": i[4],
         "expected_sha256": i[5], "found_sha256": i[6], "status": i[7], "resolved_at": _utc(i[8])}
        for i in incidents]}
    body["restorations"] = {"n2_to_n1": int(metrics.restorations.labels(source="n2", target="n1")._value.get())}
    return body


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    from .forensics import _bearer_ok
    if not _bearer_ok(request):
        return JSONResponse({"detail": "Bearer jury token required"}, status_code=401)
    report = await request.app.state.integrity.run_pass(reason="manual")
    return {"status": "done", "report": report, **_integrity_body(request.app.state)}
