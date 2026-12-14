# Équipe strongly-connected-components — Chronique de confiance

## Démarrage rapide (poste de développement)

```bash
./start.sh                                  # cherche le kit à côté de ce dossier (../Phase 1 HK_2026/KIT)
./start.sh "/chemin/vers/Phase 1 HK_2026/KIT"   # ou HK_KIT_DIR=... ./start.sh
./start.sh --bundle /chemin/vers/bundle     # charge un bundle d'images déjà préparé
```

`start.sh` vérifie Docker (Compose v2) et Python, charge les images `hk2026/*` manquantes avec
l'outil du kit (`bundle_tool.py load`, ou `prepare` puis `load` s'il n'y a pas de bundle : Internet
nécessaire), crée `.env` depuis `.env.example` avec des secrets aléatoires s'il n'existe pas (jamais
écrasé), puis lance les deux commandes ci-dessous et attend `/health`. En cas d'échec, il affiche les
logs de l'API. Sous Windows, le lancer depuis WSL ou Git Bash. Il ne remplace pas les commandes
du jury, qui restent celles ci-dessous.

Docker Hub ne sert plus `minio/minio`, donc `bundle_tool.py prepare` échoue sur MinIO. Dans ce cas,
`start.sh` télécharge les images manquantes par leur empreinte figée dans `images.lock.json` (MinIO
aussi depuis `quay.io/minio/minio`, même empreinte). Si cela échoue aussi, il faut le bundle hors
ligne des organisateurs : `./start.sh --bundle <dossier>`.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false      # l'image API s'installe depuis vendor/wheels, sans Internet
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer (base, archives, spool, Prometheus)
```

Aucune autre commande n'est nécessaire : le service `storage-init` crée les buckets (N1 versionné,
N2/N3 en Object Lock COMPLIANCE), la base applique `db/migrations/` au premier démarrage.
`/health` répond `healthy` en général 10 à 70 s après `up` (premier démarrage de TimescaleDB compris).

Tests :

```bash
# tests unitaires du socle (sur la machine hôte, Python 3.12 + pytest)
HK_KIT_VECTORS=<kit>/KIT/test-vectors python3 -m pytest api/tests -q

# parcours complet (79 vérifications), lancé dans l'image de l'API contre la pile démarrée.
# <cles> = dossier qui contient la clé privée de DÉVELOPPEMENT du générateur (jamais dans ce dossier).
docker compose run --rm --no-deps -v "<kit>:/kit:ro" -v "$PWD/tests:/tests" -v "<cles>:/keys:ro" \
    api python /tests/e2e.py all
```

`tests/e2e.py` accepte aussi `send N`, `replicated [délai]` et `peakprobe N` (utilisés pour la panne
de N2 et le pic). Les résultats sont écrits dans `tests/out/`.

## Notre architecture

1. `POST /ingest/batch` (FastAPI, processus principal) lit le corps, compte les événements dans la
   fenêtre glissante d'1 s (difficulté 6 ou 8 bits), puis envoie le lot à un **pool de processus**.
2. Le processus de calcul fait les contrôles 1 à 6 dans l'ordre (structure, PoW, hash, clé, signature,
   horloge), puis nettoie le lot (minimisation, pseudonymes, secrets masqués, chiffrement par sujet),
   calcule les feuilles et la racine Merkle et écrit l'objet d'archive dans un **spool** local.
3. De retour dans le processus principal : contrôle 7 (rejeu) puis une transaction PostgreSQL qui
   écrit `events` (COPY), le maillon `custody` (tête de chaîne gardée en mémoire sous un verrou, donc
   aucune branche) et l'identifiant de rejeu. Réponse `202` après le commit.
4. Tâches de fond : réplication spool → N1, N2, N3 (4 fils par nœud, file d'attente quand un nœud
   est arrêté, rattrapage au retour) ; vérificateur d'intégrité toutes les 10 s (ETag N1 comparés à
   `custody`, relectures complètes par échantillon, réparation N1 depuis N2 puis N3, incident audité).
   La base chaude garde 24 h d'événements (politique de rétention TimescaleDB du socle).
5. Un refus n'écrit qu'une ligne `rejections` (expéditeur pseudonymisé), rien dans `events`,
   `custody` ni MinIO.
6. Routes d'enquête (`/forensics/search`, `/privacy/*`, `/audit/access`) : chaque accès, accepté ou
   refusé, est une ligne chaînée de `audit_log`.

Services ajoutés : aucun (12 services du socle). Volume ajouté : `api-spool`.

## Nos choix de vie privée

- **Gardé en clair** : horodatage, type de source, nœud, action, statut, type d'événement. Ce sont
  les faits de sécurité utiles à l'enquête.
- **Pseudonymisé** : `src_ip`, `dst_ip`, `subject_id`, `actor` deviennent un HMAC-SHA256 tronqué à
  16 caractères hexadécimaux (clé `HK_HMAC_KEY`). Une enquête peut chercher une IP en clair : l'API
  calcule son pseudonyme et ne stocke jamais la valeur.
- **Chiffré par sujet** : les valeurs d'origine et le texte libre nettoyé sont scellés en AES-256-GCM
  avec une clé propre à chaque sujet, elle-même chiffrée par une clé maîtresse dérivée de
  `HK_MASTER_KEY`. Le déchiffrement exige les deux approbations (`HK_APPROVAL_A` et `B`).
- **Effacement (crypto-effacement)** : `/privacy/erase/{subject_id}` détruit la clé du sujet (deux
  approbations exigées). Les copies WORM de N2/N3 restent, mais ne sont plus lisibles ; les racines
  Merkle et la chaîne de garde restent valides. Une preuve d'effacement est enregistrée et auditée.
  Les lots reçus plus tard pour ce sujet ne gardent pas ses données personnelles.
- **Secrets** : détectés par leur forme (en-têtes `Authorization`, JWT, mots de passe `clé=valeur`,
  cookies et identifiants de session, clés PEM, préfixes de clés connus, longues chaînes aléatoires)
  et remplacés par `[REDACTED:type]` avant tout stockage, journaux compris. Le texte libre perd aussi
  les e-mails, IP et identifiants de l'événement (`[REDACTED:email]`, `[REDACTED:ip]`, `[REDACTED:id]`).
- **Limite d'export** : 100 résultats par page, 5 pages au plus par requête, 30 recherches par
  minute et par dossier, pas d'export CSV. Toute tentative refusée est auditée.

## Nos choix techniques

- **Pool de processus pour les contrôles et le nettoyage** (un processus par vCPU accordé à l'API).
  Un lot de 500 événements coûte ~18-20 ms de calcul ; dans le processus principal, ce calcul
  bloquait `/health` et la fenêtre PoW. Alternative écartée : des fils Python (le GIL les sérialise).
- **Tête de chaîne en mémoire + verrou, écriture en COPY** : la transaction ne relit pas la base
  pour trouver le dernier maillon. Mesure : COPY de 500 lignes ~11-12 ms, commit ~1,5 ms. Deux index
  inutilisés (`action`, `event_type`) ont été supprimés : ~2,5 ms gagnées par lot chacun.
- **Spool avant les archives** : le `202` part après le commit en base ; les trois copies MinIO sont
  écrites juste après depuis le spool, donc une panne de N2 ne bloque pas l'ingestion. Mesure :
  retard de réplication p99 0,47 s (N1), 0,67 s (N2), 0,55 s (N3) sur 1 906 lots à 15 000 ev/s.
  Réglages PostgreSQL (`shared_buffers`, WAL) dans `docker-compose.yml`, sans toucher à la durabilité.
  Alternative écartée : compresser l'archive (gzip niveau 1 : −50 % de taille mais +7 ms par lot).

## Limites connues

- **p99 au-dessus de 50 ms sur notre machine de test.** 60 s à 15 000 ev/s : 14 851 ev/s
  atteints, 1 800/1 800 lots en `202`, aucun `5xx`, mais 56 % des lots sous 50 ms côté serveur et un
  p99 entre 0,5 et 1 s. La cause mesurée est le disque de la machine de test (~50 MB/s en écriture,
  pauses d'E/S) ; sans MinIO, 88 % des lots passent sous 50 ms. À remesurer sur la machine du jury.
- La recherche par empreinte de feuille parcourt la base chaude (index retiré pour la charge) :
  rare et limitée par le quota de recherches.
- Sur notre machine de test, cAdvisor ne voit que le cgroup racine : les panneaux `container_*`
  (CPU, mémoire, réseau par service) restent vides. Les autres panneaux des 7 tableaux du jury
  sont alimentés (107/117 requêtes avec données).
- Pour que le panneau D « Refus déclarés = refus enregistrés ? » trouve sa paire, Prometheus retire
  les étiquettes de cible des métriques `hk_db_rows_*` (voir `monitoring/prometheus/prometheus.yml`).
- L'archive du kit reçue ne contient pas `SHA256SUMS.txt` : `verify-kit.py` échoue pour cette raison.
- **L'archive produite par `remettre.py` ne stocke pas les modes Unix.** Les fichiers extraits avec Info-ZIP
  `unzip` arrivent en `0600`, illisibles pour les conteneurs (UID `hk`, `nobody`, 472) : la pile ne démarre
  pas après extraction. Correctif local, inclus dans le rendu : `archive-modes.py` réécrit les permissions
  réelles (644, `start.sh` en 755) dans l'archive après `remettre.py`, sans toucher ni aux contenus ni aux
  dates figées ; l'empreinte SHA-256 est alors recalculée. Voir `preuves/archive-fresh-start.txt`
  (démarrage vérifié sur l'archive extraite).
- **Poste de développement Docker rootless sans contrôleur CPU.** Sur un poste où Docker tourne en rootless et
  où la session utilisateur n'a que les contrôleurs cgroup `memory`/`pids` délégués, Docker refuse les limites
  CPU (« NanoCPUs can not be set, as your kernel does not support CPU CFS scheduler or the cgroup is not
  mounted »). Ces postes démarrent la pile avec un fichier d'override local qui neutralise les clés `cpus`
  (les limites mémoire restent appliquées) : `docker compose -f docker-compose.yml -f <override-local.yml>
  up -d --pull never`. L'override est conservé hors du dossier de remise : `docker-compose.yml` et ses
  limites restent ceux du jury. Récupération de l'image MinIO : `minio/minio` a été supprimé de Docker Hub
  (fin 2026) et `quay.io/minio/minio` est passé en accès restreint ; le repli de `start.sh` échoue donc.
  L'image exacte figée dans `images.lock.json` (empreinte `sha256:a1ea29fa…`) reste disponible dans l'archive
  publique `jcometki/minio` (même empreinte, octet pour octet) : `docker pull
  jcometki/minio@sha256:a1ea29fa28355559ef137d71fc570e508a214ec84ff8083e39bc5428980b015e` puis
  `docker tag <image> hk2026/minio:2025-04-22`.

## Outils d'assistance et licences

- **Claude (Anthropic), assistant de programmation par IA** : a écrit la plus grande partie du code
  de `api/app/`, la migration `db/migrations/002_equipe.sql`, `tests/e2e.py` et ce README, à la
  demande de l'équipe. L'équipe relit et répond du code.
- Aucun code repris d'un autre projet. Bibliothèques : uniquement celles du socle
  (`api/requirements.txt` inchangé : FastAPI MIT, Uvicorn BSD-3, psycopg LGPL-3, minio Apache-2.0,
  cryptography Apache-2.0/BSD, prometheus-client Apache-2.0).
