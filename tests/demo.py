"""Short demo flow for a human reader: real requests to the running stack, printed as a transcript.

Run it like e2e.py (inside the api image, kit and dev keys mounted):

    docker compose run --rm --no-deps -v "$KIT:/kit:ro" -v "$PWD/tests:/tests" \
        -v "$KEYS:/keys:ro" api python /tests/demo.py

Uses only the kit generator's synthetic data. Approval values and tokens are never printed.
The transcript is written to /tests/out/demo-transcript.md.
"""
from __future__ import annotations

import json
import sys
import time

sys.path.insert(0, "/tests")
import e2e  # noqa: E402  (helpers: batch, send, http, q, s3, resign, weak_pow, wait_for)
from e2e import ENV, INVESTIGATOR, batch, http, q, resign, send, wait_for, weak_pow  # noqa: E402

OUT: list[str] = []


def say(text: str = "") -> None:
    print(text, flush=True)
    OUT.append(text)


def short(body, keys=None, limit=600) -> str:
    if isinstance(body, dict) and keys:
        body = {k: body[k] for k in keys if k in body}
    text = json.dumps(body, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + " …"


def step(title: str) -> None:
    say(f"\n## {title}\n")


def main() -> None:
    say("# Démo HK 2026 — requêtes réelles sur la plateforme qui tourne")
    say(f"\nHeure du serveur au début : {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} UTC. "
        "Données : générateur synthétique du kit uniquement.")

    step("1. Santé")
    code, body = http("GET", "/health")
    say(f"`GET /health` → **{code}** `{short(body)}`")

    step("2. Lots valides (générateur)")
    good = []
    for scenario in ("normal", "mixed", "ddos", "brute_force", "sqli"):
        b = batch(scenario, count=100)
        code, body = send(b)
        good.append(b)
        say(f"- `POST /ingest/batch` scénario `{scenario}`, 100 événements → **{code}** "
            f"`{short(body, ['status', 'events', 'custody_seq', 'merkle_root'])}`")
    for _ in range(25):
        b = batch("normal", count=200)
        send(b)
        good.append(b)
        time.sleep(0.3)
    say(f"- puis 25 lots de 200 événements en ~10 s (tous acceptés : "
        f"{q('SELECT count(*) FROM custody')[0][0]} maillons dans la chaîne de garde)")

    step("3. Lot avec des secrets dans le texte")
    b = batch("secret_leak", count=100)
    code, body = send(b)
    say(f"`POST /ingest/batch` scénario `secret_leak` → **{code}** `{short(body, ['status', 'events'])}`")
    rows = q("SELECT content_masked FROM events WHERE batch_id::text = %s AND content_masked LIKE %s LIMIT 3",
             (b["batch_id"], "%[REDACTED:%"))
    say("Ce qui est stocké dans la base (les secrets sont remplacés avant tout stockage) :")
    for (text,) in rows:
        say(f"- `{text[:160]}`")

    step("4. Lots piégés (chacun refusé, rien n'est stocké)")
    replay = good[0]
    code, body = send(replay)
    say(f"- Rejeu du premier lot → **{code}** `{short(body, ['cause', 'detail'])}`")
    bad_sig = batch(count=20)
    bad_sig["signature"] = good[1]["signature"]
    code, body = send(bad_sig)
    say(f"- Signature d'un autre lot → **{code}** `{short(body, ['cause', 'detail'])}`")
    changed = batch(count=20)
    changed["logs"][0]["status"] = 200 if changed["logs"][0]["status"] != 200 else 201
    code, body = send(changed)
    say(f"- Contenu modifié après signature → **{code}** `{short(body, ['cause', 'detail'])}`")
    code, body = send(weak_pow(batch(count=20)))
    say(f"- Preuve de travail trop faible → **{code}** `{short(body, ['cause', 'detail'])}`")
    from datetime import datetime, timedelta, timezone
    code, body = send(batch(count=20, created_at=datetime.now(timezone.utc) + timedelta(minutes=5)))
    say(f"- Horloge décalée de +5 min → **{code}** `{short(body, ['cause', 'detail'])}`")
    say(f"- Lignes `rejections` (expéditeur pseudonymisé) : "
        f"{q('SELECT cause, http_code, sender_pseudo FROM rejections ORDER BY id DESC LIMIT 5')}")

    step("5. Un pirate modifie une archive N1 → détection et réparation automatiques")
    target = good[2]["batch_id"]
    t0 = time.time()
    e2e.RESULTS.clear()
    e2e.test_corruption(target)
    inc = q("SELECT status, round(extract(epoch FROM (resolved_at - detected_at))::numeric, 2) FROM integrity_incidents"
            " WHERE batch_id::text = %s ORDER BY id DESC LIMIT 1", (target,))
    say(f"Un bit changé dans `batches/{target}.json` sur N1. Résultat : "
        + "; ".join(f"{r['check']} = {'OK' if r['ok'] else 'ÉCHEC'}" for r in e2e.RESULTS)
        + f". Incident : {inc} (fini {time.time() - t0:.1f} s après l'attaque).")

    step("6. Enquête : sans les bons en-têtes, puis avec")
    log = good[0]["logs"][3]
    code, body = http("GET", f"/forensics/search?q={log['log_id']}")
    say(f"- Sans rôle ni dossier → **{code}** `{short(body)}`")
    code, body = http("GET", f"/forensics/search?q={log['log_id']}", headers=INVESTIGATOR)
    masked = body.get("log", {}) if isinstance(body, dict) else {}
    say(f"- Enquêteur + dossier + justification → **{code}**, contenu masqué : `{masked.get('content', '')[:260]}`")
    if isinstance(body, dict) and "merkle_proof" in body:
        say(f"  preuve Merkle valide : {body['merkle_proof']['valid']} ; chaîne de garde : "
            f"`{short(body['custody'], ['seq', 'chain_valid', 'signature_valid', 'storage_nodes'])}`")
    both = dict(INVESTIGATOR, **{"X-HK-Approval-A": ENV["HK_APPROVAL_A"], "X-HK-Approval-B": ENV["HK_APPROVAL_B"]})
    code, body = http("GET", f"/forensics/search?q={log['log_id']}", headers=both)
    say(f"- Avec les deux approbations → **{code}**, `decrypted: {body['log']['decrypted']}` "
        "(valeurs d'origine visibles par l'enquêteur seulement, et l'accès est audité)")
    code, body = http("GET", f"/forensics/search?q={good[0]['batch_id']}&limit=1000", headers=INVESTIGATOR)
    say(f"- Export massif (1 000 par page) → **{code}** `{short(body)}`")

    step("7. Droit à l'oubli : effacement d'une personne")
    subject_log = good[1]["logs"][0]
    jury = {"Authorization": f"Bearer {ENV['HK_JURY_TOKEN']}"}
    code, body = http("POST", f"/privacy/erase/{subject_log['subject_id']}", headers=jury)
    say(f"- Sans les deux approbations → **{code}** `{short(body)}`")
    full = dict(jury, **{"X-HK-Approval-A": ENV["HK_APPROVAL_A"], "X-HK-Approval-B": ENV["HK_APPROVAL_B"]})
    code, body = http("POST", f"/privacy/erase/{subject_log['subject_id']}", headers=full)
    say(f"- Avec les deux → **{code}** `{short(body, ['status', 'events_affected', 'proof'])}`")
    code, body = http("GET", f"/forensics/search?q={subject_log['log_id']}", headers=both)
    say(f"- Recherche avec les deux approbations après effacement → **{code}**, `decrypted: "
        f"{body['log']['decrypted']}`, preuve Merkle valide : {body['merkle_proof']['valid']}, "
        f"statut : `{body['custody']['integrity_status']}`")

    step("8. État final")
    code, body = http("GET", "/integrity/status")
    say(f"`GET /integrity/status` → **{code}** `{short(body)}`")
    code, body = http("GET", "/storage/status")
    say(f"`GET /storage/status` → **{code}** `{short(body, limit=500)}`")
    with open("/tests/out/demo-transcript.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(OUT) + "\n")


if __name__ == "__main__":
    main()
