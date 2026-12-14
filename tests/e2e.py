"""End-to-end checks for the HK 2026 Phase 1 stack.

Run it inside the api image, on the compose networks, so it can reach the API, the hot base and the
three MinIO nodes directly:

    docker compose run --rm --no-deps -v "$KIT:/kit:ro" -v "$PWD/tests:/tests" \
        -v "$KEYS:/keys:ro" api python /tests/e2e.py all

$KIT is the kit folder (it holds KIT/generator-dev) and $KEYS holds dev-private.pem from
`hk2026_generator.py setup-keys`. Every check prints PASS or FAIL and the whole run is written to
/tests/out/e2e-<phase>.json. Sub-commands: all, send N, replicated, corruption.
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/kit/KIT/generator-dev")
sys.path.insert(0, "/srv")

import psycopg  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from minio import Minio  # noqa: E402

import hk2026_generator as gen  # noqa: E402
from app import hklib  # noqa: E402
from app.audit import format_at, row_hash  # noqa: E402

API = os.environ.get("E2E_API", "http://api:8080")
ENV = os.environ
KEY = gen.load_private_key(__import__("pathlib").Path("/keys/dev-private.pem"))
RESULTS: list[dict] = []
SEED = int(time.time() * 1000) % 1_000_000_000
NODE_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
BUCKET = "logs"
CLEAR_MARKERS = ("198.51.100.", "203.0.113.", "subject-0", "user-0", "HKDEV-")
INVESTIGATOR = {"X-HK-Role": "investigator", "X-HK-Case-ID": "CASE-E2E-001",
                "X-HK-Reason": "End-to-end check of the forensic access rules"}


# --- small helpers -----------------------------------------------------------------------------

def check(name: str, ok: bool, detail="") -> bool:
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""), flush=True)
    return ok


def http(method: str, path: str, body=None, headers=None, timeout=15):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            code = resp.status
    except urllib.error.HTTPError as err:
        raw, code = err.read(), err.code
    try:
        return code, json.loads(raw)
    except ValueError:
        return code, raw.decode("utf-8", "replace")


def db():
    return psycopg.connect(host="hot", dbname=ENV["HK_DB_NAME"], user=ENV["HK_DB_USER"],
                           password=ENV["HK_DB_PASSWORD"], autocommit=True)


def q(sql, args=()):
    with db() as conn:
        return conn.execute(sql, args).fetchall()


def s3(node: str) -> Minio:
    return Minio(NODE_HOSTS[node], access_key=ENV["HK_MINIO_ROOT_USER"], secret_key=ENV["HK_MINIO_ROOT_PASSWORD"],
                 secure=False)


def batch(scenario="normal", count=50, created_at=None, difficulty=6, key=KEY, seed=None):
    global SEED
    SEED += 1
    return gen.generate_batch(seed=seed if seed is not None else SEED, count=count, scenario=scenario,
                              created_at=created_at or datetime.now(timezone.utc), difficulty=difficulty,
                              private_key=key)


def resign(b: dict, key=KEY) -> dict:
    """Recompute hash, signature and PoW after a change to the logs (a valid batch again)."""
    canonical = hklib.canonical_json(b["logs"])
    b["payload_hash"] = hklib.sha256_hex(canonical)
    b["signature"] = base64.b64encode(key.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode()
    b["pow_nonce"], _ = gen.find_pow(b["pow_challenge"], b["payload_hash"], b["pow_difficulty"])
    return b


def weak_pow(b: dict) -> dict:
    """A nonce whose digest has fewer than 6 leading zero bits."""
    nonce = 0
    while hklib.leading_zero_bits(hklib.pow_digest(b["pow_challenge"], b["payload_hash"], nonce)) >= 6:
        nonce += 1
    b["pow_nonce"] = nonce
    return b


def send(b) -> tuple[int, dict]:
    return http("POST", "/ingest/batch", json.dumps(b, ensure_ascii=False).encode("utf-8"))


def node_has(node: str, key: str) -> bool:
    try:
        s3(node).stat_object(BUCKET, key)
        return True
    except Exception:  # noqa: BLE001
        return False


def wait_for(fn, timeout: float, step: float = 0.5):
    end = time.time() + timeout
    while True:
        value = fn()
        if value or time.time() > end:
            return value
        time.sleep(step)


# --- the checks --------------------------------------------------------------------------------

def test_health():
    code, body = http("GET", "/health")
    check("health answers 200 with hot/n1/n2/n3", code == 200 and all(
        k in json.dumps(body) for k in ("hot", "n1", "n2", "n3")), body)


def test_accept_and_replay():
    accepted = []
    for scenario in ("normal", "mixed", "secret_leak", "ddos", "brute_force", "sqli"):
        b = batch(scenario, count=100)
        code, body = send(b)
        check(f"fresh {scenario} batch accepted (202)", code == 202, body)
        accepted.append(b)
    code, body = send(accepted[0])
    check("same batch sent again refused as replay (409)", code == 409, body)
    return accepted


def refused_cases():
    cases = []
    b = batch()
    b["signature"] = base64.b64encode(KEY.sign(b"something else", ec.ECDSA(hashes.SHA256()))).decode()
    cases.append(("invalid signature", b, 403, "signature"))
    cases.append(("insufficient proof of work", weak_pow(batch()), 429, "pow"))
    b = batch()
    b["logs"][0]["status"] = 599   # content changed after signing, announced hash kept
    cases.append(("content changed after the hash", b, 422, "hash"))
    other = ec.generate_private_key(ec.SECP256R1())
    b = batch(key=other)
    cases.append(("other signing key", b, 403, "key"))
    cases.append(("clock 5 minutes ahead", batch(created_at=datetime.now(timezone.utc) + timedelta(minutes=5)),
                  422, "clock"))
    cases.append(("clock 5 minutes behind", batch(created_at=datetime.now(timezone.utc) - timedelta(minutes=5)),
                  422, "clock"))
    b = batch()
    del b["logs"][0]["timestamp"]
    cases.append(("missing field", b, 422, "structure"))
    b = batch()
    b["logs"] = []
    cases.append(("empty logs list", b, 422, "structure"))
    # several defects: the first check in the official order decides the answer
    b = weak_pow(batch())
    b["logs"][0]["status"] = 599
    cases.append(("weak PoW + changed content -> PoW first", b, 429, "pow"))
    b = batch()
    b["logs"][0]["status"] = 599
    b["signature"] = base64.b64encode(KEY.sign(b"x", ec.ECDSA(hashes.SHA256()))).decode()
    cases.append(("changed content + bad signature -> hash first", b, 422, "hash"))
    b = batch(key=other, created_at=datetime.now(timezone.utc) + timedelta(minutes=10))
    cases.append(("other key + stale clock -> key first", b, 403, "key"))
    return cases


def test_refusals():
    before = q("SELECT count(*) FROM rejections")[0][0]
    cases = refused_cases()
    for name, b, want, cause in cases:
        code, body = send(b)
        check(f"refused: {name} -> {want}", code == want, {"got": code, "body": body})
        bid = b.get("batch_id")
        events = q("SELECT count(*) FROM events WHERE batch_id::text = %s", (bid,))[0][0]
        custody = q("SELECT count(*) FROM custody WHERE batch_id::text = %s", (bid,))[0][0]
        rej = q("SELECT cause, http_code FROM rejections WHERE batch_id = %s ORDER BY id DESC LIMIT 1", (bid,))
        stored = any(node_has(n, f"batches/{bid}.json") for n in NODE_HOSTS)
        check(f"refused: {name} leaves no event, no custody, no object, one rejection",
              events == 0 and custody == 0 and not stored and rej and rej[0] == (cause, want),
              {"events": events, "custody": custody, "stored": stored, "rejection": rej})
    after = q("SELECT count(*) FROM rejections")[0][0]
    check("one rejections row per refused batch", after - before == len(cases), {"added": after - before})
    secrets_in_rejections = q("SELECT count(*) FROM rejections WHERE sender_pseudo !~ '^[0-9a-f]{16}$'")[0][0]
    check("rejections hold a 16-hex pseudonym, never the sender in clear", secrets_in_rejections == 0)


def test_parallel_chain():
    batches = [batch("mixed", count=40) for _ in range(100)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        codes = list(pool.map(lambda b: send(b)[0], batches))
    check("100 batches sent in parallel all accepted", codes.count(202) == 100,
          {c: codes.count(c) for c in set(codes)})
    rows = q("SELECT seq, batch_id::text, previous_hash, current_hash, payload_hash, merkle_root, created_at,"
             " source_module, pow_nonce, pow_difficulty FROM custody ORDER BY seq")
    ok, prev = True, hklib.GENESIS_HASH
    for seq, bid, previous, current, ph, root, created, module, nonce, diff in rows:
        expect = hklib.custody_hash(prev, bid, ph, root, created, module, nonce, diff)
        if previous != prev or current != expect:
            ok = False
            break
        prev = current
    check("custody chain has one branch and every hash recomputes by hand", ok, {"rows": len(rows)})
    by_id = {r[1]: r for r in rows}
    roots_ok = all(hklib.merkle_root(hklib.merkle_leaves(b["logs"])) == by_id[b["batch_id"]][5]
                   for b in batches if b["batch_id"] in by_id)
    check("Merkle root of each batch recomputes from the original logs", roots_ok)
    return batches


def test_replication(batches, timeout=30):
    ids = [b["batch_id"] for b in batches]

    def all_written():
        rows = q("SELECT count(*) FROM custody WHERE batch_id::text = ANY(%s) AND storage ? 'n1' AND storage ? 'n2'"
                 " AND storage ? 'n3'", (ids,))
        return rows[0][0] == len(ids)

    check(f"{len(ids)} batches written on N1, N2 and N3", wait_for(all_written, timeout))
    sample = ids[:5]
    same = True
    for bid in sample:
        datas = []
        for node in NODE_HOSTS:
            version = q("SELECT storage->%s->>'version_id' FROM custody WHERE batch_id::text = %s", (node, bid))[0][0]
            resp = s3(node).get_object(BUCKET, f"batches/{bid}.json", version_id=version)
            datas.append(hashlib.sha256(resp.read()).hexdigest())
            resp.close()
        recorded = q("SELECT storage->'n1'->>'sha256' FROM custody WHERE batch_id::text = %s", (bid,))[0][0]
        same &= len(set(datas)) == 1 and datas[0] == recorded
    check("the three copies are identical and match the recorded SHA-256", same)


def test_worm(bid: str):
    key = f"batches/{bid}.json"
    for node in ("n2", "n3"):
        client = s3(node)
        stat = client.stat_object(BUCKET, key)
        refused = False
        try:
            client.remove_object(BUCKET, key, version_id=stat.version_id)
        except Exception:  # noqa: BLE001
            refused = True
        check(f"{node}: deleting the archived version is refused (WORM)", refused)
        client.put_object(BUCKET, key, io.BytesIO(b"tampered"), 8)
        old = client.get_object(BUCKET, key, version_id=stat.version_id)
        kept = hashlib.sha256(old.read()).hexdigest()
        old.close()
        recorded = q("SELECT storage->%s->>'sha256' FROM custody WHERE batch_id::text = %s", (node, bid))[0][0]
        check(f"{node}: an overwrite only adds a version, the recorded version is unchanged", kept == recorded)


def test_no_clear_data():
    rows = q("SELECT count(*) FROM events WHERE content_masked ~ %s OR src_ip_pseudo ~ '\\.' OR actor_pseudo ~ 'user-'"
             " OR subject_pseudo ~ 'subject-'", ("198\\.51\\.100\\.|203\\.0\\.113\\.|HKDEV-|subject-0|user-0",))
    check("hot base: no clear IP, subject, actor or secret", rows[0][0] == 0, rows)
    other = q("SELECT count(*) FROM audit_log WHERE details::text ~ %s OR coalesce(reason,'') ~ %s",
              ("198\\.51\\.100\\.|203\\.0\\.113\\.|HKDEV-|subject-0", "HKDEV-"))
    check("audit log: no clear personal data or secret", other[0][0] == 0)
    for node in NODE_HOSTS:
        client = s3(node)
        found, scanned = [], 0
        for obj in client.list_objects(BUCKET, recursive=True):
            resp = client.get_object(BUCKET, obj.object_name)
            text = resp.read().decode("utf-8", "replace")
            resp.close()
            if text == "tampered":   # the WORM test's extra version
                continue
            scanned += 1
            found += [m for m in CLEAR_MARKERS if m in text]
        check(f"{node}: no clear IP, subject, actor or secret in {scanned} objects", not found, found[:5])


def test_corruption(bid: str):
    key = f"batches/{bid}.json"
    n1 = s3("n1")
    resp = n1.get_object(BUCKET, key)
    good = resp.read()
    meta = {k: v for k, v in resp.headers.items() if k.lower().startswith("x-amz-meta-")}
    resp.close()
    bad = bytearray(good)
    bad[len(bad) // 2] ^= 0x01   # one flipped bit, metadata still claims the old SHA-256
    n1.put_object(BUCKET, key, io.BytesIO(bytes(bad)), len(bad),
                  metadata={k[len("x-amz-meta-"):]: v for k, v in meta.items()})
    started = time.time()

    def repaired():
        rows = q("SELECT status, found_sha256 FROM integrity_incidents WHERE batch_id::text = %s ORDER BY id DESC"
                 " LIMIT 1", (bid,))
        return rows if rows and rows[0][0] in ("restored", "failed") else None

    rows = wait_for(repaired, 30)
    took = time.time() - started
    detected = q("SELECT extract(epoch FROM detected_at)::float8 FROM integrity_incidents WHERE batch_id::text = %s"
                 " ORDER BY id DESC LIMIT 1", (bid,))
    check("corrupted N1 object detected within 15 s", bool(detected) and detected[0][0] - started <= 15,
          {"seconds": round(detected[0][0] - started, 1) if detected else None})
    check("incident closed as restored", bool(rows) and rows[0][0] == "restored", {"rows": rows, "took": took})
    resp = n1.get_object(BUCKET, key)
    now = resp.read()
    resp.close()
    n2 = s3("n2").get_object(BUCKET, key, version_id=q(
        "SELECT storage->'n2'->>'version_id' FROM custody WHERE batch_id::text = %s", (bid,))[0][0])
    reference = n2.read()
    n2.close()
    check("N1 copy identical to N2 after repair", now == reference == good)
    audit = q("SELECT action, result FROM audit_log WHERE details::text LIKE %s ORDER BY seq", (f"%{bid}%",))
    check("incident and restore written to the audit log",
          ("integrity_incident", "failed") in audit and any(a == "restore" for a, _ in audit), audit)


def test_forensics(batches):
    b = batches[0]
    log = b["logs"][3]
    code, body = http("GET", f"/forensics/search?q={log['log_id']}")
    check("search without headers refused (403)", code == 403, body)
    code, body = http("GET", f"/forensics/search?q={log['log_id']}",
                      headers={"X-HK-Role": "investigator", "X-HK-Case-ID": "C1", "X-HK-Reason": "too short"})
    check("search with a too-short reason refused (403)", code == 403, body)
    denied = q("SELECT count(*) FROM audit_log WHERE action = 'forensic_denied' AND result = 'denied'")[0][0]
    check("refused searches are audited", denied >= 2)
    code, body = http("GET", f"/forensics/search?q={log['log_id']}", headers=INVESTIGATOR)
    ok = code == 200 and body["log"]["log_id"] == log["log_id"] and not body["log"]["decrypted"]
    check("legit search answers 200 with masked content", ok, body if not ok else "")
    if code == 200:
        text = json.dumps(body)
        check("masked answer holds no clear IP, subject or actor",
              not any(m in text for m in (log["src_ip"], log["dst_ip"], log["subject_id"], log["actor"])))
        proof = body["merkle_proof"]
        check("Merkle proof verifies by hand", hklib.verify_merkle_proof(proof["leaf_hash"], proof["siblings"],
                                                                          proof["root"]))
        check("custody part present with chain_valid", body["custody"].get("chain_valid") is True, body["custody"])
    one = dict(INVESTIGATOR, **{"X-HK-Approval-A": ENV["HK_APPROVAL_A"]})
    code, body = http("GET", f"/forensics/search?q={log['log_id']}", headers=one)
    check("one approval: no decrypted content", code == 200 and not body["log"]["decrypted"]
          and log["src_ip"] not in json.dumps(body))
    both = dict(one, **{"X-HK-Approval-B": ENV["HK_APPROVAL_B"]})
    code, body = http("GET", f"/forensics/search?q={log['log_id']}", headers=both)
    clear = json.loads(body["log"]["content"]) if code == 200 and body["log"]["decrypted"] else {}
    check("both approvals: decrypted content returned", clear.get("src_ip") == log["src_ip"]
          and clear.get("subject_id") == log["subject_id"], body if not clear else "")
    audited = q("SELECT result FROM audit_log WHERE action = 'decrypt' ORDER BY seq DESC LIMIT 2")
    check("decrypted access and denied decrypt are audited", {r[0] for r in audited} == {"allowed", "denied"},
          audited)
    code, body = http("GET", f"/forensics/search?q={b['batch_id']}&limit=1000", headers=INVESTIGATOR)
    check("mass export (1000 per page) refused (403)", code == 403, body)
    code, body = http("GET", f"/forensics/search?q={b['batch_id']}&page=6", headers=INVESTIGATOR)
    check("page 6 refused (403)", code == 403, body)
    code, body = http("GET", f"/forensics/search?q={b['batch_id']}&format=csv", headers=INVESTIGATOR)
    check("csv export refused (403)", code == 403, body)
    exports = q("SELECT count(*) FROM audit_log WHERE action = 'export' AND result = 'denied'")[0][0]
    check("refused exports are audited", exports >= 3)
    code, body = http("GET", f"/forensics/search?q={log['src_ip']}", headers=INVESTIGATOR)
    check("search by clear IP works through its pseudonym", code == 200 and body["total"] >= 1, body)


def test_erase(batches):
    b = batches[1]
    log = b["logs"][0]
    subject = log["subject_id"]
    code, body = http("POST", f"/privacy/erase/{subject}")
    check("erase without token refused", code in (401, 403), body)
    jury = {"Authorization": f"Bearer {ENV['HK_JURY_TOKEN']}"}
    code, body = http("POST", f"/privacy/erase/{subject}", headers=jury)
    check("erase with token but no approvals refused (403)", code == 403, body)
    full = dict(jury, **{"X-HK-Approval-A": ENV["HK_APPROVAL_A"], "X-HK-Approval-B": ENV["HK_APPROVAL_B"]})
    code, body = http("POST", f"/privacy/erase/{subject}", headers=full)
    check("erase with token and both approvals succeeds", code == 200 and body.get("status") == "erased", body)
    proof = body.get("proof") if isinstance(body, dict) else None
    code, status = http("GET", f"/privacy/status/{subject}", headers=jury)
    check("privacy status shows the erasure and its proof", code == 200 and status.get("erased") is True, status)
    both = dict(INVESTIGATOR, **{"X-HK-Approval-A": ENV["HK_APPROVAL_A"], "X-HK-Approval-B": ENV["HK_APPROVAL_B"]})
    code, body = http("GET", f"/forensics/search?q={log['log_id']}", headers=both)
    text = json.dumps(body)
    check("after erasure the subject's data can no longer be decrypted",
          code == 200 and not body["log"]["decrypted"] and log["src_ip"] not in text
          and body["custody"]["integrity_status"] == "erased", body)
    check("Merkle proof still valid after erasure", code == 200 and body["merkle_proof"]["valid"])
    key = q("SELECT wrapped_key IS NULL FROM subject_keys WHERE subject_pseudo = %s",
            (hklib.pseudonym(ENV["HK_HMAC_KEY"], subject),))
    check("the subject's data key is destroyed", bool(key) and key[0][0] is True)
    if proof:
        row = q("SELECT current_hash FROM audit_log WHERE seq = %s", (proof["audit_seq"],))
        check("erasure proof points at a real audit line", row and row[0][0] == proof["audit_hash"])
    later = batch(count=10)
    for event in later["logs"]:
        event["subject_id"] = subject
    resign(later)
    code, _ = send(later)
    stored = q("SELECT count(*) FROM events WHERE batch_id::text = %s AND content_masked IS NOT NULL",
               (later["batch_id"],))[0][0]
    check("new events for an erased subject keep no personal data", code == 202 and stored == 0,
          {"code": code, "with_content": stored})


def test_chains():
    code, body = http("POST", "/integrity/verify", headers={"Authorization": f"Bearer {ENV['HK_JURY_TOKEN']}"},
                      timeout=60)
    check("POST /integrity/verify with the jury token runs a pass", code == 200, body)
    code, body = http("GET", "/integrity/status")
    check("integrity status: custody and audit chains valid", code == 200
          and json.dumps(body).count("true") >= 2, body)
    rows = q("SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash"
             " FROM audit_log ORDER BY seq")
    prev, ok = hklib.GENESIS_HASH, True
    for seq, at, action, role, case_id, reason, result, details, previous, current in rows:
        if previous != prev or row_hash(previous, format_at(at), action, role, case_id, reason, result, details) != current:
            ok = False
            break
        prev = current
    check("audit chain recomputes by hand", ok, {"rows": len(rows), "stopped_at": seq if rows and not ok else None})
    code, body = http("GET", "/audit/access?action=erase", headers=INVESTIGATOR)
    check("GET /audit/access answers with entries", code == 200 and len(body.get("entries", body.get("items", [])))
          >= 1, body if code != 200 else "")
    code, body = http("GET", "/audit/access")
    check("GET /audit/access without the investigator role refused", code == 403)


# --- phases ------------------------------------------------------------------------------------

def save(phase: str) -> int:
    failed = [r for r in RESULTS if not r["ok"]]
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed", flush=True)
    report = {"phase": phase, "at": datetime.now(timezone.utc).isoformat(), "passed": len(RESULTS) - len(failed),
              "failed": len(failed), "checks": RESULTS}
    # tests/out peut manquer ou ne pas être inscriptible (clone neuf monté depuis un hôte Linux) :
    # le résultat ci-dessus reste valable, le fichier part alors dans /tmp du conteneur.
    for directory in ("/tests/out", "/tmp/e2e-out"):
        try:
            os.makedirs(directory, exist_ok=True)
            with open(f"{directory}/e2e-{phase}.json", "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=1, default=str)
            break
        except OSError as exc:
            print(f"(could not write {directory}: {exc.strerror})", flush=True)
    return 1 if failed else 0


def main() -> int:
    phase = sys.argv[1] if len(sys.argv) > 1 else "all"
    if phase == "all":
        test_health()
        accepted = test_accept_and_replay()
        test_refusals()
        parallel = test_parallel_chain()
        test_replication(accepted + parallel)
        test_worm(accepted[0]["batch_id"])
        test_corruption(accepted[1]["batch_id"])
        test_forensics(accepted)
        test_erase(accepted)
        test_no_clear_data()
        test_chains()
    elif phase == "send":
        n = int(sys.argv[2])
        sent = [batch("mixed", count=100) for _ in range(n)]
        codes = [send(b)[0] for b in sent]
        check(f"{n} batches accepted while a node is down (no 5xx)", codes.count(202) == n,
              {c: codes.count(c) for c in set(codes)})
        with open("/tests/out/outage-ids.json", "w") as fh:
            json.dump([b["batch_id"] for b in sent], fh)
    elif phase == "peakprobe":
        # during a peak (> 20,000 events/s in the last second) a batch with only 6 or 7 bits must get 429
        codes = []
        for _ in range(int(sys.argv[2]) if len(sys.argv) > 2 else 5):
            b = batch("normal", count=20)
            nonce = 0
            while hklib.leading_zero_bits(hklib.pow_digest(b["pow_challenge"], b["payload_hash"], nonce)) not in (6, 7):
                nonce += 1
            b["pow_nonce"] = nonce
            codes.append(send(b)[0])
            time.sleep(0.3)
        check("during the peak, batches with 6-7 bits of PoW are refused (429)", codes.count(429) == len(codes),
              codes)
    elif phase == "replicated":
        ids = json.load(open("/tests/out/outage-ids.json"))
        started = time.time()
        test_replication([{"batch_id": i} for i in ids], timeout=float(sys.argv[2]) if len(sys.argv) > 2 else 120)
        check("catch-up time", True, {"seconds": round(time.time() - started, 1)})
        print("catch-up seconds:", round(time.time() - started, 1))
    return save(phase)


if __name__ == "__main__":
    sys.exit(main())
