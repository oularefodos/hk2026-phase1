"""Archive copies on N1 (warm, versioned) and N2/N3 (cold, WORM), plus the spool.

Flow for one accepted batch (web analogy: a job queue with retries):
  1. Before the database commit, the archived object is written to the spool (a folder on a
     Docker volume). If the API crashes after the commit, the copy can still be finished later.
  2. After the commit, one job per node is queued. Small thread pools (one per node) do the PUTs.
  3. When the three copies exist, the spool file is deleted and custody.storage gets the
     version ids (one UPDATE per second for all finished batches).
If a node is down, its jobs go to a backlog (ids only, no bytes in memory). When the node is
back, the backlog is replayed from the spool (or from another node, checked against the
SHA-256 recorded in custody).
"""

from __future__ import annotations

import io
import logging
import os
import queue
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

import urllib3
from minio import Minio
from minio.error import S3Error

from . import hklib
from .config import BUCKET, MINIO_HOSTS, NODES, SPOOL_DIR
from .metrics import metrics

log = logging.getLogger("hk.storage")

THREADS_PER_NODE = 4


def object_key(batch_id: str) -> str:
    return f"batches/{batch_id}.json"


def manifest_key(batch_id: str) -> str:
    return f"manifests/{batch_id}.json"


def make_client(node: str, settings, read_timeout: float = 10.0) -> Minio:
    """MinIO client with short timeouts and no hidden retries: a stopped node must fail fast."""
    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=1.0, read=read_timeout), retries=False, maxsize=40,
        cert_reqs="CERT_NONE")
    return Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password,
                 secure=False, http_client=http)


def build_manifest(batch_id: str, custody: dict, leaves: list[str], object_sha256: str) -> bytes:
    """Manifest kept next to the object in N2 and N3: enough to check N1 without trusting N1."""
    return hklib.canonical_json({
        "format": "hk2026-manifest/1", "batch_id": batch_id, "object_key": object_key(batch_id),
        "object_sha256": object_sha256, "payload_hash": custody["payload_hash"],
        "merkle_root": custody["merkle_root"], "leaves": leaves, "event_count": len(leaves),
        "created_at": custody["created_at"], "source_module": custody["source_module"],
        "custody": {"seq": custody["seq"], "previous_hash": custody["previous_hash"],
                    "current_hash": custody["current_hash"]},
    })


class Spool:
    """One file per batch not yet copied everywhere (archive object + manifest)."""

    def __init__(self, path: str = SPOOL_DIR):
        self.path = path
        os.makedirs(path, exist_ok=True)

    def _file(self, batch_id: str, kind: str) -> str:
        return os.path.join(self.path, f"{batch_id}.{kind}")

    def write(self, batch_id: str, kind: str, data: bytes) -> None:
        tmp = self._file(batch_id, kind) + ".tmp"
        with open(tmp, "wb") as handle:
            handle.write(data)
        os.replace(tmp, self._file(batch_id, kind))

    def read(self, batch_id: str, kind: str) -> bytes | None:
        try:
            with open(self._file(batch_id, kind), "rb") as handle:
                return handle.read()
        except FileNotFoundError:
            return None

    def delete(self, batch_id: str) -> None:
        for kind in ("archive", "manifest"):
            try:
                os.remove(self._file(batch_id, kind))
            except FileNotFoundError:
                pass

    def batch_ids(self) -> list[str]:
        return sorted({name.split(".")[0] for name in os.listdir(self.path) if not name.endswith(".tmp")})


class Job:
    __slots__ = ("batch_id", "sha256", "md5", "archive", "manifest", "queued_at")

    def __init__(self, batch_id, sha256, md5, archive=None, manifest=None):
        self.batch_id, self.sha256, self.md5 = batch_id, sha256, md5
        self.archive, self.manifest = archive, manifest
        self.queued_at = time.monotonic()


class Replicator:
    def __init__(self, settings, spool: Spool):
        self.settings = settings
        self.spool = spool
        self.clients = {node: make_client(node, settings) for node in NODES}
        self.healthy = {node: True for node in NODES}
        self.queues = {node: queue.Queue() for node in NODES}
        self.lock = threading.Lock()
        self.pending = {node: OrderedDict() for node in NODES}   # batch_id -> queued_at (queue + in flight)
        self.backlog = {node: OrderedDict() for node in NODES}   # batch_id -> Job without bytes (node was down)
        self.outstanding: dict[str, set] = {}                    # batch_id -> nodes still to write
        self.done: list[tuple[str, str, dict]] = []              # (batch_id, node, storage entry) to save in DB
        self.last_sync = {node: None for node in NODES}
        self.last_retention_until: dict[str, str | None] = {node: None for node in NODES}
        self.threads = [threading.Thread(target=self._run, args=(node,), daemon=True, name=f"repl-{node}-{i}")
                        for node in NODES for i in range(THREADS_PER_NODE)]
        for thread in self.threads:
            thread.start()

    # --- queueing ---------------------------------------------------------------------
    def submit(self, job: Job, nodes=NODES) -> None:
        with self.lock:
            self.outstanding.setdefault(job.batch_id, set()).update(nodes)
            for node in nodes:
                if job.batch_id in self.pending[node] or job.batch_id in self.backlog[node]:
                    continue
                self.pending[node][job.batch_id] = job.queued_at
                self.queues[node].put(job)

    def is_pending(self, batch_id: str) -> set:
        with self.lock:
            return set(self.outstanding.get(batch_id, ()))

    def set_health(self, node: str, ok: bool) -> None:
        self.healthy[node] = ok

    def resume_backlog(self, node: str, limit: int = 400) -> int:
        """Called when a node answers again: put parked jobs back in its queue (oldest first)."""
        moved = 0
        with self.lock:
            while self.backlog[node] and moved < limit:
                batch_id, job = self.backlog[node].popitem(last=False)
                self.pending[node][batch_id] = job.queued_at
                self.queues[node].put(job)
                moved += 1
        return moved

    def _oldest(self, node: str) -> float | None:
        times = list(self.pending[node].values()) + [job.queued_at for job in self.backlog[node].values()]
        return min(times) if times else None

    def update_gauges(self) -> None:
        now = time.monotonic()
        with self.lock:
            for node in NODES:
                oldest = self._oldest(node)
                metrics.replication_pending.labels(node=node).set(len(self.pending[node]) + len(self.backlog[node]))
                metrics.replication_lag.labels(node=node).set(0 if oldest is None else round(now - oldest, 3))

    def lag_seconds(self, node: str) -> float:
        with self.lock:
            oldest = self._oldest(node)
        return 0.0 if oldest is None else round(time.monotonic() - oldest, 3)

    def take_done(self) -> list[tuple[str, str, dict]]:
        with self.lock:
            done, self.done = self.done, []
        return done

    # --- the copy itself ----------------------------------------------------------------
    def _load_bytes(self, job: Job) -> tuple[bytes, bytes | None]:
        """Bytes of a parked job: spool first, else a node whose copy has the expected SHA-256."""
        archive = self.spool.read(job.batch_id, "archive")
        manifest = self.spool.read(job.batch_id, "manifest")
        if archive is None or hklib.sha256_hex(archive) != job.sha256:
            archive = None
            for node in ("n2", "n3", "n1"):
                try:
                    response = self.clients[node].get_object(BUCKET, object_key(job.batch_id))
                    data = response.read()
                    response.close()
                    response.release_conn()
                except Exception:  # noqa: BLE001
                    continue
                if hklib.sha256_hex(data) == job.sha256:
                    archive = data
                    break
        if manifest is None:
            for node in ("n2", "n3"):
                try:
                    response = self.clients[node].get_object(BUCKET, manifest_key(job.batch_id))
                    manifest = response.read()
                    response.close()
                    response.release_conn()
                    break
                except Exception:  # noqa: BLE001
                    continue
        if archive is None:
            raise LookupError(f"no clean copy of {job.batch_id} available")
        return archive, manifest

    def _put(self, node: str, key: str, data: bytes, sha256: str):
        return self.clients[node].put_object(BUCKET, key, io.BytesIO(data), len(data),
                                             content_type="application/json", metadata={"sha256": sha256})

    def _write(self, node: str, job: Job) -> dict:
        archive, manifest = job.archive, job.manifest
        if archive is None or (node != "n1" and manifest is None):
            archive, manifest = self._load_bytes(job)
        result = self._put(node, object_key(job.batch_id), archive, job.sha256)
        if result.etag.strip('"') != job.md5:
            raise IOError(f"{node}: ETag differs after write")
        entry = {"key": object_key(job.batch_id), "sha256": job.sha256, "etag": job.md5,
                 "version_id": result.version_id,
                 "written_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}
        if node != "n1":
            if manifest is None:
                raise LookupError("manifest missing")
            mresult = self._put(node, manifest_key(job.batch_id), manifest, hklib.sha256_hex(manifest))
            entry["manifest_key"] = manifest_key(job.batch_id)
            entry["manifest_version_id"] = mresult.version_id
            retain = datetime.now(timezone.utc) + timedelta(days=self.settings.worm_retention_days)
            self.last_retention_until[node] = retain.isoformat().replace("+00:00", "Z")
        return entry

    def _run(self, node: str) -> None:
        q = self.queues[node]
        while True:
            job = q.get()
            if not self.healthy[node]:
                self._park(node, job)
                continue
            try:
                entry = self._write(node, job)
            except Exception as exc:  # noqa: BLE001 - node down, timeout, missing data...
                metrics.replication_writes.labels(node=node, result="failed").inc()
                log.warning("copy to %s failed for one batch: %s", node, type(exc).__name__)
                if isinstance(exc, (urllib3.exceptions.HTTPError, OSError, S3Error)) and not isinstance(exc, LookupError):
                    self.healthy[node] = False
                self._park(node, job)
                continue
            metrics.replication_writes.labels(node=node, result="ok").inc()
            self.last_sync[node] = entry["written_at"]
            with self.lock:
                self.pending[node].pop(job.batch_id, None)
                self.done.append((job.batch_id, node, entry))
                left = self.outstanding.get(job.batch_id)
                if left is not None:
                    left.discard(node)
                    if not left:
                        del self.outstanding[job.batch_id]
                        self.spool.delete(job.batch_id)

    def _park(self, node: str, job: Job) -> None:
        light = Job(job.batch_id, job.sha256, job.md5)   # keep ids only, bytes are in the spool
        light.queued_at = job.queued_at
        with self.lock:
            self.pending[node].pop(job.batch_id, None)
            self.backlog[node][job.batch_id] = light
        time.sleep(0.05)
