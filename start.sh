#!/usr/bin/env bash
# HK 2026 — démarrage en une commande (poste de développement).
#
#   ./start.sh                     cherche le kit à côté de ce dossier
#   ./start.sh "/chemin/vers/KIT"  ou HK_KIT_DIR=/chemin/vers/KIT ./start.sh
#   ./start.sh --bundle /chemin/vers/bundle   charge un bundle d'images déjà préparé
#
# Étapes : vérifie Docker et Python, charge les images hk2026/* manquantes avec l'outil
# du kit, crée .env s'il n'existe pas (jamais écrasé), construit l'API, démarre la pile
# hors ligne (--pull never) et attend /health.
# Ce script ne change rien aux commandes du jury (docker compose build / up).

set -euo pipefail

TEAM_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$TEAM_DIR"

KIT_ARG=""
BUNDLE_ARG="${HK_BUNDLE_DIR:-}"
WAIT_SECONDS="${HK_START_TIMEOUT:-240}"

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage ;;
    --kit) [ $# -ge 2 ] || fail "--kit needs a folder"; KIT_ARG="$2"; shift 2 ;;
    --bundle) [ $# -ge 2 ] || fail "--bundle needs a folder"; BUNDLE_ARG="$2"; shift 2 ;;
    -*) fail "unknown option: $1 (see ./start.sh --help)" ;;
    *) KIT_ARG="$1"; shift ;;
  esac
done

# ---------------------------------------------------------------- Docker
say "Checking Docker"
command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Install Docker Desktop (Mac/Windows) or Docker Engine (Linux), then run ./start.sh again."
docker info >/dev/null 2>&1 || fail "Docker is installed but not running (or you have no access to it). Start Docker Desktop or the docker service, then run ./start.sh again."

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1 && docker-compose version --short 2>/dev/null | grep -Eq '^v?[2-9]'; then
  COMPOSE=(docker-compose)
else
  fail "Docker Compose v2 is needed ('docker compose', with a space). Update Docker Desktop, or install the docker-compose-plugin package."
fi
echo "Docker OK, compose: ${COMPOSE[*]}"

case "$(uname -m)" in
  arm64|aarch64) echo "Note: this machine is ARM. The kit images are linux/amd64, so Docker runs them with emulation (slower)." ;;
esac

# ---------------------------------------------------------------- Python
PY=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
    PY="$candidate"; break
  fi
done
[ -n "$PY" ] || fail "Python 3.9 or newer is needed (for the kit's image tool and to create .env). Install it, then run ./start.sh again."

# ---------------------------------------------------------------- Images
# Mêmes références que docker-compose.yml (valeurs par défaut).
IMAGES=(
  "${HK_IMAGE_PYTHON:-hk2026/python:3.12.11-slim}"
  "${HK_IMAGE_TIMESCALE:-hk2026/timescaledb:2.18.2-pg16}"
  "${HK_IMAGE_MINIO:-hk2026/minio:2025-04-22}"
  "${HK_IMAGE_PROMETHEUS:-hk2026/prometheus:v3.5.0}"
  "${HK_IMAGE_GRAFANA:-hk2026/grafana:12.1.0}"
  "${HK_IMAGE_CADVISOR:-hk2026/cadvisor:v0.49.1}"
  "${HK_IMAGE_NODE_EXPORTER:-hk2026/node-exporter:v1.8.2}"
  "${HK_IMAGE_POSTGRES_EXPORTER:-hk2026/postgres-exporter:v0.15.0}"
  "${HK_IMAGE_BLACKBOX:-hk2026/blackbox-exporter:v0.25.0}"
)

missing_images() {
  local image
  for image in "${IMAGES[@]}"; do
    docker image inspect "$image" >/dev/null 2>&1 || echo "$image"
  done
}

kit_ok() { [ -n "$1" ] && [ -f "$1/offline-images/bundle_tool.py" ]; }

find_kit() {
  local d
  for d in "$KIT_ARG" "${HK_KIT_DIR:-}"; do
    [ -n "$d" ] || continue
    if kit_ok "$d"; then (cd -- "$d" && pwd); return 0; fi
    if kit_ok "$d/KIT"; then (cd -- "$d/KIT" && pwd); return 0; fi
    printf '\nERROR: no kit found in "%s" (expected offline-images/bundle_tool.py inside the KIT folder).\n' "$d" >&2
    return 1
  done
  for d in "../Phase 1 HK_2026/KIT" ../KIT ../*/KIT ../*/*/KIT; do
    if kit_ok "$d"; then (cd -- "$d" && pwd); return 0; fi
  done
  printf '\nERROR: the kit was not found next to this folder. Pass its KIT folder:\n  ./start.sh "/path/to/Phase 1 HK_2026/KIT"   (or set HK_KIT_DIR)\n' >&2
  return 1
}

say "Checking the hk2026/* Docker images"
MISSING=$(missing_images)
if [ -z "$MISSING" ]; then
  echo "All 9 images are already loaded."
else
  echo "Missing images:"; printf '  %s\n' $MISSING
  KIT=$(find_kit) || exit 1
  TOOL="$KIT/offline-images/bundle_tool.py"
  echo "Kit: $KIT"

  BUNDLE=""
  if [ -n "$BUNDLE_ARG" ]; then
    [ -f "$BUNDLE_ARG/SHA256SUMS.txt" ] || fail "'$BUNDLE_ARG' is not an image bundle (no SHA256SUMS.txt inside)."
    BUNDLE="$BUNDLE_ARG"
  elif [ -f "$KIT/offline-images/bundle/SHA256SUMS.txt" ]; then
    BUNDLE="$KIT/offline-images/bundle"
  fi

  if [ -n "$BUNDLE" ]; then
    say "Loading the images from $BUNDLE"
    "$PY" "$TOOL" load --bundle "$BUNDLE" || fail "the kit refused or could not load the bundle (see the FAIL line above)."
  else
    OUT="$KIT/offline-images/bundle"
    if [ -d "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
      OUT="$KIT/offline-images/bundle-$(date +%Y%m%d-%H%M%S)"
    fi
    say "No image bundle found: preparing one with the kit (needs internet, about 3 GB)"
    echo "Output: $OUT"
    if "$PY" "$TOOL" prepare --output "$OUT"; then
      say "Loading the images from $OUT"
      "$PY" "$TOOL" load --bundle "$OUT" || fail "the kit refused or could not load the bundle (see the FAIL line above)."
    else
      # Docker Hub ne sert plus minio/minio (dépôt supprimé fin 2025), donc `prepare` peut échouer.
      # Repli : télécharger chaque image manquante par son empreinte figée dans images.lock.json
      # (même empreinte = même image, octet pour octet), puis lui donner son nom local hk2026/*.
      # MinIO est aussi cherché sur quay.io (son autre registre officiel) et postgres-exporter sur
      # Docker Hub, toujours avec la même empreinte.
      if [ -d "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
        echo "Note: the unfinished bundle in $OUT can be deleted."
      fi
      say "The kit could not build a bundle. Trying a direct download of the missing images, pinned by digest"
      # shellcheck disable=SC2086
      "$PY" -I - "$KIT/offline-images/images.lock.json" $(missing_images) <<'PYEOF' || fail "some images could not be downloaded (see above). The MinIO image is no longer on Docker Hub: ask the organizers for the offline image bundle, then run ./start.sh --bundle /path/to/bundle."
import json, subprocess, sys
lock_path, wanted = sys.argv[1], set(sys.argv[2:])
images = json.load(open(lock_path, encoding="utf-8"))["images"]
extra = {"minio": ["quay.io/minio/minio"], "postgres-exporter": ["prometheuscommunity/postgres-exporter"]}

def repository(ref):
    name = ref.split("@", 1)[0]
    head, _, last = name.rpartition("/")
    if ":" in last:
        last = last.split(":", 1)[0]
    return f"{head}/{last}" if head else last

def docker(*args, quiet=False):
    return subprocess.run(["docker", *args], capture_output=quiet, text=True)

failed = []
for image in images:
    local = image["local_ref"]
    if local not in wanted:
        continue
    digest = image["index_digest"]
    sources = [repository(image["ref"])] + extra.get(image["name"], [])
    for repo in sources:
        source = f"{repo}@{digest}"
        print(f"\n[{image['name']}] {source}", flush=True)
        if docker("pull", "--platform", "linux/amd64", source).returncode != 0:
            continue
        inspect = docker("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", source, quiet=True)
        if inspect.stdout.strip() != "linux/amd64":
            print(f"  wrong platform: {inspect.stdout.strip()}")
            continue
        if docker("tag", source, local).returncode == 0:
            print(f"  OK -> {local}")
            break
    else:
        failed.append(local)
if failed:
    print("\nCould not get: " + ", ".join(failed))
    sys.exit(1)
PYEOF
    fi
  fi

  MISSING=$(missing_images)
  [ -z "$MISSING" ] || fail "these images are still missing after loading: $MISSING"
fi

# ---------------------------------------------------------------- .env
say "Checking .env"
if [ -f .env ]; then
  echo ".env already exists, kept as it is."
else
  [ -f .env.example ] || fail ".env.example is missing, so .env cannot be created."
  # Même règle que KIT/scripts/creer-equipe.py : chaque valeur « change-me… » devient un secret aléatoire.
  "$PY" -I - .env.example .env <<'PYEOF'
import secrets, sys
src, dst = sys.argv[1], sys.argv[2]
lines = []
for line in open(src, encoding="utf-8").read().splitlines():
    key, sep, value = line.partition("=")
    if sep and value.startswith("change-me"):
        line = f"{key}={secrets.token_hex(24)}"
    lines.append(line)
with open(dst, "x", encoding="utf-8", newline="\n") as out:
    out.write("\n".join(lines) + "\n")
PYEOF
  chmod 600 .env
  echo "Created .env from .env.example with random secrets (DEV public key of the kit)."
fi

env_value() {
  local value
  value=$(grep -E "^$1=" .env 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r"' || true)
  printf '%s' "${value:-$2}"
}
API_PORT=$(env_value HK_PUBLIC_PORT 19443)
GRAFANA_PORT=$(env_value HK_GRAFANA_PORT 19300)

# ---------------------------------------------------------------- Build + up
say "Building the API image (offline)"
"${COMPOSE[@]}" build --pull=false || fail "the build failed (see above)."

say "Starting the stack (offline, --pull never)"
"${COMPOSE[@]}" up -d --pull never || {
  "${COMPOSE[@]}" ps -a || true
  fail "the stack did not start (see above)."
}

# ---------------------------------------------------------------- Health
say "Waiting for http://localhost:$API_PORT/health (up to ${WAIT_SECONDS} s)"
if "$PY" -I - "$API_PORT" "$WAIT_SECONDS" <<'PYEOF'
import json, sys, time, urllib.request
port, limit = sys.argv[1], int(sys.argv[2])
url = f"http://127.0.0.1:{port}/health"
start = time.monotonic()
last = "no answer yet"
while time.monotonic() - start < limit:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            body = response.read().decode("utf-8", "replace")
            if response.status == 200:
                print(f"\nhealthy after {time.monotonic() - start:.0f} s: {body[:200]}")
                sys.exit(0)
            last = f"HTTP {response.status}"
    except Exception as exc:  # pas encore prêt
        last = str(exc)
    print(".", end="", flush=True)
    time.sleep(2)
print(f"\nstill not healthy after {limit} s (last: {last})")
sys.exit(1)
PYEOF
then
  cat <<EOF

The platform is up.
  API      http://localhost:$API_PORT    (health: http://localhost:$API_PORT/health)
  Grafana  http://localhost:$GRAFANA_PORT    (home: "HK 2026 — Synthèse du jury")

  Status   ${COMPOSE[*]} ps
  Stop     ${COMPOSE[*]} down
  Reset    ${COMPOSE[*]} down -v   (deletes all data)
EOF
else
  "${COMPOSE[@]}" ps -a || true
  say "Last API logs"
  "${COMPOSE[@]}" logs --tail 80 api || true
  fail "the API did not become healthy. The logs above say why. You can run ./start.sh again after fixing it."
fi
