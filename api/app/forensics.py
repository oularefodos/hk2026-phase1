"""Investigate without spying (SUJET.md part 5): forensic search, crypto-erasure, audit access.

Access rules (web analogy: route guards / middleware, written out explicitly here):
  * /forensics/search needs X-HK-Role=investigator, X-HK-Case-ID and X-HK-Reason (20-300 chars).
    Missing one -> 403, written in the audit log.
  * Results are masked. Clear personal data only with BOTH approval headers (A and B).
  * Anti mass-export (documented in README.md): at most 100 results per page, at most 5 pages per
    query, no "match everything" query, at most 30 searches per minute per case. Beyond: 403/429.
  * /privacy/erase needs the jury Bearer token AND both approvals.
  * Every search, refusal, decrypted access, blocked export and erasure adds a chained audit row.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import re
import time
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import crypto, hklib
from .config import BUCKET, FORENSIC_MAX_PAGE, FORENSIC_PAGE_SIZE, FORENSIC_RATE_PER_MINUTE, NODES
from .metrics import metrics
from .pipeline import scrub_identifiers
from .redaction import redact
from .storage import object_key

router = APIRouter()

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PAGE_SIZE_PARAMS = ("limit", "page_size", "per_page", "size")
EXPORT_PARAMS = ("export", "download", "format", "all", "dump")

EVENT_COLUMNS = ("log_id::text, batch_id::text, event_ts, received_at, source_type, source_node, src_ip_pseudo,"
                 " dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status, event_type, content_masked,"
                 " leaf_index, leaf_hash")


def _utc(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def safe_text(value: str | None, limit: int = 300) -> str | None:
    """Text written to the audit log: no secret, no IP, no e-mail."""
    if value is None:
        return None
    text, _ = redact(value[:limit])
    return scrub_identifiers(text, ())


def _equal(given: str | None, expected: str) -> bool:
    return bool(given) and bool(expected) and hmac.compare_digest(given.encode(), expected.encode())


def _bearer_ok(request: Request) -> bool:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    return scheme.lower() == "bearer" and _equal(token.strip(), request.app.state.settings.jury_token)


def _approvals(request: Request) -> tuple[bool, bool]:
    """(both approvals valid, at least one approval header present)"""
    settings = request.app.state.settings
    a, b = request.headers.get("x-hk-approval-a"), request.headers.get("x-hk-approval-b")
    return _equal(a, settings.approval_a) and _equal(b, settings.approval_b), bool(a or b)


class ForensicState:
    """Small in-memory caches and the per-case rate limit."""

    def __init__(self):
        self.rate: dict[str, deque] = defaultdict(deque)
        self.leaves: OrderedDict[str, list[str]] = OrderedDict()
        self.archives: OrderedDict[str, dict] = OrderedDict()

    def allow(self, case_id: str) -> bool:
        now = time.monotonic()
        hits = self.rate[case_id]
        while hits and hits[0] < now - 60:
            hits.popleft()
        if len(hits) >= FORENSIC_RATE_PER_MINUTE:
            return False
        hits.append(now)
        return True

    @staticmethod
    def remember(cache: OrderedDict, key: str, value, size: int = 64) -> None:
        cache[key] = value
        while len(cache) > size:
            cache.popitem(last=False)


def _route(request: Request) -> str:
    """The route template (/privacy/erase/{subject_id}), never the path: the path can hold a subject id."""
    route = request.scope.get("route")
    return getattr(route, "path", None) or request.url.path


async def _deny(request: Request, reason: str, code: int, message: str, *, action="forensic_denied",
                role=None, case_id=None, why=None, query=None) -> JSONResponse:
    audit = request.app.state.audit
    try:
        await audit.write(action, "denied", role=safe_text(role, 32), case_id=safe_text(case_id, 128),
                          reason=safe_text(why), details={"denial": reason, "route": _route(request),
                                                          "query": safe_text(query, 128)})
    except Exception:  # noqa: BLE001 - the refusal itself must still be answered
        pass
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    return JSONResponse({"status": "denied", "reason": reason, "detail": message}, status_code=code)


async def _guard(request: Request, query: str | None):
    """The three mandatory headers. Returns (role, case_id, reason) or a 403 response."""
    headers = request.headers
    role, case_id, why = headers.get("x-hk-role"), headers.get("x-hk-case-id"), headers.get("x-hk-reason")
    if (role or "").strip() != "investigator":
        return await _deny(request, "role", 403, "X-HK-Role: investigator is required", role=role,
                           case_id=case_id, why=why, query=query)
    if not case_id or not case_id.strip() or len(case_id) > 128:
        return await _deny(request, "case", 403, "X-HK-Case-ID is required", role=role, why=why, query=query)
    if why is None or not 20 <= len(why.strip()) <= 300:
        return await _deny(request, "reason", 403, "X-HK-Reason must be 20 to 300 characters", role=role,
                           case_id=case_id, why=why, query=query)
    return role.strip(), case_id.strip(), why.strip()


def _page_args(request: Request) -> tuple[int, int, str | None]:
    """(page, page_size, export problem or None)"""
    params = request.query_params
    size = FORENSIC_PAGE_SIZE
    for name in PAGE_SIZE_PARAMS:
        if name in params:
            try:
                size = int(params[name])
            except ValueError:
                return 1, size, f"{name} is not a number"
            if size > FORENSIC_PAGE_SIZE:
                return 1, size, f"more than {FORENSIC_PAGE_SIZE} results per page"
            size = max(1, size)
    try:
        page = max(1, int(params.get("page", "1")))
    except ValueError:
        return 1, size, "page is not a number"
    if page > FORENSIC_MAX_PAGE:
        return page, size, f"more than {FORENSIC_MAX_PAGE} pages for one query"
    for name in EXPORT_PARAMS:
        if params.get(name, "").lower() not in ("", "0", "false", "no", "json"):
            return page, size, "bulk export is not offered"
    return page, size, None


def _classify(query: str, hmac_key: str) -> tuple[str, str]:
    """What the query is: uuid (log or batch), ip pseudonym, hash. A clear IP is pseudonymised first."""
    q = query.strip()
    try:
        return "ip", hklib.pseudonym(hmac_key, str(ipaddress.ip_address(q)))
    except ValueError:
        pass
    if UUID_RE.match(q):
        return "uuid", q.lower()
    if HEX16_RE.match(q.lower()):
        return "ip", q.lower()
    if HEX64_RE.match(q.lower()):
        return "hash", q.lower()
    return "unknown", q


async def _find_events(conn, kind: str, value: str, limit: int, offset: int) -> tuple[list, int]:
    if kind == "uuid":
        where, args = "log_id = %s::uuid OR batch_id = %s::uuid", (value, value)
    elif kind == "ip":
        where, args = "src_ip_pseudo = %s OR dst_ip_pseudo = %s", (value, value)
    else:  # a hash: leaf hash, or a batch hash (payload_hash, merkle_root, custody hash)
        cur = await conn.execute(
            "SELECT batch_id FROM custody WHERE payload_hash = %s OR merkle_root = %s OR current_hash = %s LIMIT 1",
            (value, value, value))
        row = await cur.fetchone()
        if row:
            where, args = "batch_id = %s", (row[0],)
        else:
            where, args = "leaf_hash = %s", (value,)
    cur = await conn.execute(f"SELECT count(*) FROM (SELECT 1 FROM events WHERE {where} LIMIT 501) AS hits", args)
    total = (await cur.fetchone())[0]
    cur = await conn.execute(
        f"SELECT {EVENT_COLUMNS} FROM events WHERE {where} ORDER BY received_at DESC, leaf_index LIMIT %s OFFSET %s",
        (*args, limit, offset))
    return await cur.fetchall(), total


async def _custody(conn, batch_id: str) -> dict | None:
    cur = await conn.execute(
        "SELECT c.seq, c.source_module, c.received_at, c.storage, c.signature_valid, c.integrity_status,"
        " c.merkle_root, c.payload_hash, c.created_at, c.pow_nonce, c.pow_difficulty, c.previous_hash,"
        " c.current_hash, c.event_count, (SELECT p.current_hash FROM custody p WHERE p.seq < c.seq"
        " ORDER BY p.seq DESC LIMIT 1) FROM custody c WHERE c.batch_id = %s", (batch_id,))
    row = await cur.fetchone()
    if row is None:
        return None
    keys = ("seq", "source_module", "received_at", "storage", "signature_valid", "integrity_status", "merkle_root",
            "payload_hash", "created_at", "pow_nonce", "pow_difficulty", "previous_hash", "current_hash",
            "event_count", "parent_hash")
    return dict(zip(keys, row))


async def _leaves(request: Request, conn, batch_id: str, custody: dict) -> list[str]:
    cache = request.app.state.forensic.leaves
    if batch_id in cache:
        return cache[batch_id]
    cur = await conn.execute("SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index", (batch_id,))
    leaves = [row[0] for row in await cur.fetchall()]
    if len(leaves) != custody["event_count"]:   # hot copy expired: take the manifest kept on N2/N3
        leaves = []
        for node in ("n2", "n3"):
            try:
                data = await asyncio.to_thread(_get_object, request, node, f"manifests/{batch_id}.json")
                manifest = json.loads(data)
                if hklib.merkle_root([bytes.fromhex(x) for x in manifest["leaves"]]) == custody["merkle_root"]:
                    leaves = manifest["leaves"]
                    break
            except Exception:  # noqa: BLE001
                continue
    ForensicState.remember(cache, batch_id, leaves)
    return leaves


def _get_object(request: Request, node: str, key: str) -> bytes:
    client = request.app.state.replicator.clients[node]
    response = client.get_object(BUCKET, key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


async def _archive(request: Request, batch_id: str, expected_sha: str) -> dict | None:
    """The archived object, from N1 if intact, else N2 or N3 (always checked against custody)."""
    cache = request.app.state.forensic.archives
    if batch_id in cache:
        return cache[batch_id]
    for node in NODES:
        try:
            data = await asyncio.to_thread(_get_object, request, node, object_key(batch_id))
        except Exception:  # noqa: BLE001
            continue
        if hklib.sha256_hex(data) == expected_sha:
            archive = json.loads(data)
            ForensicState.remember(cache, batch_id, archive, size=16)
            return archive
    return None


def _chain_link_ok(request: Request, c: dict) -> bool:
    parent = c["parent_hash"] or hklib.GENESIS_HASH
    link = (c["previous_hash"] == parent and hklib.custody_hash(
        c["previous_hash"], c["batch_id"], c["payload_hash"], c["merkle_root"], c["created_at"],
        c["source_module"], c["pow_nonce"], c["pow_difficulty"]) == c["current_hash"])
    return link and request.app.state.integrity.custody_chain_ok is not False


def _masked_content(row: dict) -> str:
    return json.dumps({k: row[k] for k in ("timestamp", "source_type", "source_node", "event_type", "action",
                                            "status", "src_ip_pseudo", "dst_ip_pseudo", "subject_pseudo",
                                            "actor_pseudo")} | {"text": row.get("text")}, ensure_ascii=False)


@router.get("/forensics/search")
async def forensics_search(request: Request):
    state = request.app.state
    query = request.query_params.get("q")
    guard = await _guard(request, query)
    if isinstance(guard, JSONResponse):
        return guard
    role, case_id, why = guard
    page, size, problem = _page_args(request)
    kind, value = _classify(query or "", state.settings.hmac_key)
    if problem is None and (not query or kind == "unknown"):
        problem = "the query must be one log_id, batch_id, IP (or its pseudonym) or hash"
    if problem:
        return await _deny(request, "export", 403, problem, action="export", role=role, case_id=case_id,
                           why=why, query=query)
    if not state.forensic.allow(case_id):
        return await _deny(request, "export", 429, f"more than {FORENSIC_RATE_PER_MINUTE} searches per minute",
                           action="export", role=role, case_id=case_id, why=why, query=query)
    decrypt, approval_given = _approvals(request)

    results = []
    async with state.db.connection() as conn:
        rows, total = await _find_events(conn, kind, value, size, (page - 1) * size)
        custody_cache: dict[str, dict | None] = {}
        erased_cache: dict[str, bool] = {}
        for row in rows:
            (log_id, batch_id, event_ts, received_at, source_type, source_node, src, dst, subject, actor, action,
             status, event_type, content, leaf_index, leaf_hash) = row
            if batch_id not in custody_cache:
                custody_cache[batch_id] = await _custody(conn, batch_id)
            c = custody_cache[batch_id]
            if c is None:
                continue
            c["batch_id"] = batch_id
            if subject not in erased_cache:
                cur = await conn.execute("SELECT wrapped_key IS NULL FROM subject_keys WHERE subject_pseudo = %s",
                                         (subject,))
                found = await cur.fetchone()
                erased_cache[subject] = bool(found and found[0])
            leaves = await _leaves(request, conn, batch_id, c)
            siblings = hklib.merkle_proof([bytes.fromhex(x) for x in leaves], leaf_index) if leaves else []
            fields = {"timestamp": _utc(event_ts), "source_type": source_type, "source_node": source_node,
                      "event_type": event_type, "action": action, "status": status, "src_ip_pseudo": src,
                      "dst_ip_pseudo": dst, "subject_pseudo": subject, "actor_pseudo": actor, "text": content}
            nodes = [n for n in NODES if (c["storage"] or {}).get(n, {}).get("version_id")]
            results.append({
                "log": {"log_id": log_id, "batch_id": batch_id, "leaf_index": leaf_index,
                        "content": _masked_content(fields), "decrypted": False},
                "merkle_proof": {"leaf_hash": leaf_hash, "siblings": siblings, "root": c["merkle_root"],
                                 "valid": hklib.verify_merkle_proof(leaf_hash, siblings, c["merkle_root"])},
                "custody": {"batch_id": batch_id, "source_module": c["source_module"],
                            "received_at": _utc(c["received_at"]), "created_at": c["created_at"],
                            "storage_nodes": nodes, "chain_valid": _chain_link_ok(request, c),
                            "signature_valid": bool(c["signature_valid"]),
                            "integrity_status": "erased" if erased_cache[subject] else c["integrity_status"],
                            "seq": c["seq"], "custody_hash": c["current_hash"]},
                "_subject": subject, "_sha": (c["storage"] or {}).get("n1", {}).get("sha256"),
            })
        if decrypt and results:
            kek = crypto.derive_kek(state.settings.master_key)
            for item in results:
                if item["custody"]["integrity_status"] == "erased":
                    item["log"]["content"] = json.dumps({"erased": True}, ensure_ascii=False)
                    continue
                archive = await _archive(request, item["log"]["batch_id"], item["_sha"])
                cur = await conn.execute("SELECT wrapped_key FROM subject_keys WHERE subject_pseudo = %s",
                                         (item["_subject"],))
                key_row = await cur.fetchone()
                if archive is None or not key_row or key_row[0] is None:
                    continue
                event = archive["events"][item["log"]["leaf_index"]]
                if not event.get("sealed"):
                    continue
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                dek = crypto.unwrap_dek(kek, bytes(key_row[0]), item["_subject"])
                personal = crypto.unseal(AESGCM(dek), event["sealed"], item["log"]["log_id"])
                clear = {k: event[k] for k in ("timestamp", "source_type", "source_node", "event_type", "action",
                                                "status")} | personal
                item["log"]["content"] = json.dumps(clear, ensure_ascii=False)
                item["log"]["decrypted"] = True

    for item in results:
        item.pop("_subject", None)
        item.pop("_sha", None)
    decrypted = sum(1 for item in results if item["log"]["decrypted"])
    details = {"query_kind": kind, "query": value if kind != "unknown" else None, "results": len(results),
               "total": total, "page": page, "page_size": size}
    audit = state.audit
    await audit.write("forensic_search", "allowed", role=role, case_id=safe_text(case_id, 128),
                      reason=safe_text(why), details=details)
    if decrypt:
        await audit.write("decrypt", "allowed", role=role, case_id=safe_text(case_id, 128), reason=safe_text(why),
                          details={"query": value, "decrypted": decrypted,
                                   "log_ids": [i["log"]["log_id"] for i in results if i["log"]["decrypted"]][:100]})
    elif approval_given:
        await audit.write("decrypt", "denied", role=role, case_id=safe_text(case_id, 128), reason=safe_text(why),
                          details={"query": value, "denial": "approval"})
        metrics.forensic_denials.labels(reason="approval").inc()
    metrics.forensic_access.labels(result="allowed").inc()

    body = {"query": query, "total": total, "page": page, "page_size": size, "decrypted": decrypt,
            "results": results}
    if not results:
        return JSONResponse(body | {"detail": "no event matches (the searchable window is the hot base, 24 h)"},
                            status_code=404)
    body.update(log=results[0]["log"], merkle_proof=results[0]["merkle_proof"], custody=results[0]["custody"])
    return JSONResponse(body)


# --- crypto-erasure ---------------------------------------------------------------------------

@router.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    state = request.app.state
    subject = hklib.pseudonym(state.settings.hmac_key, subject_id)
    both, _ = _approvals(request)
    if not _bearer_ok(request) or not both:
        reason = "role" if not _bearer_ok(request) else "approval"
        metrics.privacy_erasure.labels(result="failed").inc()
        return await _deny(request, reason, 401 if reason == "role" else 403,
                           "Bearer jury token and both approvals are required", action="erase",
                           role="jury" if reason == "approval" else None, query=subject)
    ingest = state.ingest
    try:
        async with ingest.chain_lock:   # no batch can be linked while the key is destroyed
            async with state.db.connection() as conn:
                cur = await conn.execute(
                    "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
                    (subject,))
                row = await cur.fetchone()
                if row is not None and row[1] is not None:
                    await conn.rollback()
                    already = True
                else:
                    already = False
                    key_ref = crypto.key_ref(subject, bytes(row[0])) if row and row[0] else None
                    if row is None:   # never seen: a tombstone, so future events are not kept either
                        await conn.execute(
                            "INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at) VALUES (%s, NULL, now())",
                            (subject,))
                    else:
                        await conn.execute(
                            "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = now() WHERE subject_pseudo = %s",
                            (subject,))
                    cur = await conn.execute(
                        "UPDATE events SET src_ip_pseudo = NULL, dst_ip_pseudo = NULL, actor_pseudo = NULL,"
                        " content_masked = NULL WHERE subject_pseudo = %s", (subject,))
                    scrubbed = cur.rowcount
                    cur = await conn.execute("SELECT destroyed_at FROM subject_keys WHERE subject_pseudo = %s",
                                             (subject,))
                    destroyed_at = (await cur.fetchone())[0]
                    await conn.commit()
                    ingest.erased.add(subject)
                    with state.erase_generation.get_lock():
                        state.erase_generation.value += 1
    except Exception:
        metrics.privacy_erasure.labels(result="failed").inc()
        raise
    if already:
        async with state.db.connection() as conn:
            cur = await conn.execute(
                "SELECT destroyed_at, key_ref, audit_seq, audit_hash FROM erasure_proofs WHERE subject_pseudo = %s",
                (subject,))
            proof = await cur.fetchone()
        metrics.privacy_erasure.labels(result="success").inc()
        await state.audit.write("erase", "success", role="jury", details={"subject_pseudo": subject,
                                                                          "already_erased": True})
        return JSONResponse({"status": "erased", "already_erased": True, "subject_pseudo": subject,
                             "destroyed_at": _utc(proof[0]) if proof else None,
                             "key_ref": proof[1] if proof else None,
                             "proof": {"audit_seq": proof[2], "audit_hash": proof[3]} if proof else None})
    details = {"subject_pseudo": subject, "key_ref": key_ref, "key_existed": key_ref is not None,
               "destroyed_at": _utc(destroyed_at), "hot_rows_scrubbed": scrubbed,
               "untouched": "WORM objects, their hashes and the custody chain"}
    entry = await state.audit.write("erase", "success", role="jury", details=details)
    async with state.db.connection() as conn:
        await conn.execute(
            "INSERT INTO erasure_proofs (subject_pseudo, destroyed_at, key_ref, audit_seq, audit_hash)"
            " VALUES (%s, %s, %s, %s, %s) ON CONFLICT (subject_pseudo) DO NOTHING",
            (subject, destroyed_at, key_ref, entry["seq"], entry["current_hash"]))
    metrics.privacy_erasure.labels(result="success").inc()
    return JSONResponse({"status": "erased", "subject_pseudo": subject, "destroyed_at": _utc(destroyed_at),
                         "key_ref": key_ref, "hot_rows_scrubbed": scrubbed,
                         "proof": {"audit_seq": entry["seq"], "audit_hash": entry["current_hash"]}})


@router.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    state = request.app.state
    if not _bearer_ok(request) and (request.headers.get("x-hk-role") or "").strip() != "investigator":
        return await _deny(request, "role", 403, "Bearer jury token or X-HK-Role: investigator is required",
                           query="privacy_status")
    subject = hklib.pseudonym(state.settings.hmac_key, subject_id)
    async with state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT k.destroyed_at, p.key_ref, p.audit_seq, p.audit_hash FROM subject_keys k"
            " LEFT JOIN erasure_proofs p USING (subject_pseudo) WHERE k.subject_pseudo = %s"
            " AND k.destroyed_at IS NOT NULL", (subject,))
        row = await cur.fetchone()
    if row is None:
        return JSONResponse({"subject_pseudo": subject, "erased": False})
    return JSONResponse({"subject_pseudo": subject, "erased": True, "destroyed_at": _utc(row[0]),
                         "key_ref": row[1], "proof": {"audit_seq": row[2], "audit_hash": row[3]}})


# --- audit log access -------------------------------------------------------------------------

@router.get("/audit/access")
async def audit_access(request: Request):
    state = request.app.state
    headers = request.headers
    role = (headers.get("x-hk-role") or "").strip()
    if role != "investigator":
        return await _deny(request, "role", 403, "X-HK-Role: investigator is required", role=role,
                           case_id=headers.get("x-hk-case-id"), why=headers.get("x-hk-reason"), query="audit")
    page, size, problem = _page_args(request)
    if problem:
        return await _deny(request, "export", 403, problem, action="export", role=role,
                           case_id=headers.get("x-hk-case-id"), why=headers.get("x-hk-reason"), query="audit")
    params = request.query_params
    where, args = ["true"], []
    for name in ("action", "result", "case_id", "role"):
        if params.get(name):
            where.append(f"{name} = %s")
            args.append(params[name])
    for name, op in (("since", ">="), ("until", "<=")):
        if params.get(name):
            try:
                args.append(datetime.fromisoformat(params[name].replace("Z", "+00:00")))
            except ValueError:
                return JSONResponse({"detail": f"{name} must be an ISO 8601 date-time"}, status_code=422)
            where.append(f"at {op} %s")
    sql_where = " AND ".join(where)
    async with state.db.connection() as conn:
        cur = await conn.execute(f"SELECT count(*) FROM audit_log WHERE {sql_where}", args)
        total = (await cur.fetchone())[0]
        cur = await conn.execute(
            f"SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash"
            f" FROM audit_log WHERE {sql_where} ORDER BY seq DESC LIMIT %s OFFSET %s", (*args, size, (page - 1) * size))
        rows = await cur.fetchall()
    entries = [{"seq": r[0], "at": _utc(r[1]), "action": r[2], "role": r[3], "case_id": r[4], "reason": r[5],
                "result": r[6], "details": r[7], "previous_hash": r[8], "current_hash": r[9]} for r in rows]
    await state.audit.write("audit_read", "allowed", role=role, case_id=safe_text(headers.get("x-hk-case-id"), 128),
                            reason=safe_text(headers.get("x-hk-reason")),
                            details={"filters": {k: params[k] for k in ("action", "result", "since", "until")
                                                 if params.get(k)}, "returned": len(entries), "page": page})
    return JSONResponse({"total": total, "page": page, "page_size": size,
                         "chain_valid": state.integrity.audit_chain_ok, "entries": entries})
