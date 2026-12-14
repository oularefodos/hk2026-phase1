# Preuves — équipe strongly-connected-components

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

Mesures faites le 14/12/2026 sur notre machine de test (machine virtuelle de développement, pas la
machine du jury). Le parcours automatique `tests/e2e.py all` regroupe la plupart des vérifications
(79 contrôles, 79 réussis, voir `preuves/e2e-all-archive.json`). Lancement : voir `README.md`.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  Archive zip décompressée dans un dossier neuf, image API reconstruite avec `docker build --network none`
  (aucun accès réseau pendant la construction), puis `docker compose up -d --pull never` : 11 services
  `running` + `storage-init` terminé, `/health` = `healthy` après 9 s (`preuves/archive-fresh-start.txt`).
  Toutes les images sont locales ; aucun service n'a besoin d'Internet.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  Premier contrôle de `e2e.py all` : `{"status":"healthy","dependencies":{"hot":…,"n1":…,"n2":…,"n3":…}}`.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  `curl http://localhost:19300/api/search` sans identifiant → HTTP 200 (accès anonyme).
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  `curl http://localhost:19300/api/dashboards/home` → « HK 2026 — Synthèse du jury ». Présents : A, B, C, D, F, G,
  Épreuves du jury, Synthèse du jury, War Room.
- [x] les tests de `api/tests` passent
  `HK_KIT_VECTORS=<kit>/KIT/test-vectors python3 -m pytest api/tests -q` → `5 passed`.
- [x] un lot du générateur arrive sur `/ingest/batch`
  `e2e.py all` : 6 lots neufs du générateur (normal, mixed, secret_leak, ddos, brute_force, sqli) → `202`.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme
  Point pour l'équipe elle-même (`docker compose down -v` puis `up -d --pull never`, voir README).

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  `e2e.py all` : « fresh normal batch accepted (202) ».
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  `preuves/sample-corpus.txt` : 04 → 403 `signature`, 07 → 429 `pow`, 08 → 422 `clock`. Les lots « bons » à date
  fixe (01, 02, 03, 05, 06) reçoivent 422 `clock`, comme prévu par `manifest.json` quand l'horloge est contrôlée ;
  leurs équivalents régénérés à l'heure actuelle sont acceptés et le rejeu refusé en 409 (`e2e.py all`).
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  `e2e.py all` : PoW faible + contenu modifié → 429 `pow` ; contenu modifié + mauvaise signature → 422 `hash` ;
  autre clé + horloge décalée → 403 `key`.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  `e2e.py all` : « other signing key -> 403 » (`cause: key`).
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  `e2e.py all` : même lot renvoyé → 409 `replay` ; +5 min et −5 min → 422 `clock`.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  `e2e.py all` : pour chacun des 11 refus, `events=0`, `custody=0`, aucun objet dans le bucket `logs`,
  exactement une ligne `rejections` ; expéditeur stocké en pseudonyme de 16 caractères hexadécimaux.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  `preuves/peak-watch.txt` (relevé toutes les 0,5 s pendant le pic) : la fenêtre atteint 22 500 événements et la
  difficulté vaut 8 dans le même relevé (t = 18,3 s) ; retour à 6 à t = 22,3 s quand la fenêtre redescend.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  `preuves/panels-jury.txt` : panneaux de B et D (refus par cause, fenêtre glissante, difficulté, contrôles PoW)
  avec données pendant les essais.
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  D est entièrement alimenté. Dans A et B, les cases CPU, mémoire, réseau et redémarrages viennent de cAdvisor,
  qui ne voit pas les conteneurs sur notre machine de test : à vérifier sur la machine du jury.

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  `e2e.py all` : aucune valeur d'origine dans `events`, `audit_log` ni dans les objets N1/N2/N3 ;
  `docker compose logs` : 0 ligne trouvée (`preuves/logs-scan.txt`).
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  `e2e.py all` : les secrets du lot `secret_leak` sont absents de la base, de l'audit et des trois archives ;
  ils apparaissent comme `[REDACTED:type]`.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  `e2e.py all` : 106 lots écrits sur N1, N2 et N3, SHA-256 identiques. À 15 000 ev/s : retard de réplication
  max 1,00 s (N1), 0,85 s (N2), 0,86 s (N3) sur 1 906 lots (`preuves/replication-lag.txt`).
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  `e2e.py all` : « Merkle root of each batch recomputes from the original logs » et chaîne recalculée maillon
  par maillon.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  `e2e.py all` : 100 lots parallèles → 100 × `202`, chaîne de 106 maillons, une seule branche.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  `e2e.py all` : suppression de la version archivée refusée (WORM) sur N2 et N3 ; un écrasement ajoute
  seulement une version, la version enregistrée reste identique.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  `validate.py` : `live_storage_status` PASS (`preuves/validate-report.json`) ; War Room : 22 requêtes sur 22
  avec données (`preuves/panels-warroom.txt`).
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  Valeur lue dans Grafana après les essais : 0 (`preuves/panels-jury.txt`, tableau G).

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  `e2e.py all` : un bit inversé dans un objet N1 (métadonnées gardées) → incident détecté en 4,5 s.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  `e2e.py all` : incident `restored` en 4,6 s, copie N1 identique à N2, lignes d'audit `integrity_incident`
  et `restore`.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  `preuves/outage.txt` : `docker compose stop cold-n2` → `hk_storage_healthy{node="n2"}=0` lu via Grafana après
  3 s ; 40 lots acceptés pendant la panne, aucun `5xx` ; `/health` reste en 200 (`degraded`).
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  `preuves/outage.txt` et `preuves/e2e-replicated.json` : après `start cold-n2`, les 40 lots sont sur N1, N2 et N3.
- [x] âge de la dernière vérification sous 15 s
  `preuves/integrity-age.txt` : 3,3 s, 7,4 s, 1,4 s (vérification toutes les 10 s).
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  Relevé pendant les essais de panne et de corruption : toutes les cases de C et F avaient une valeur.
  Les comptes d'objets MinIO arrivent quelques minutes après un démarrage à neuf (passage du scanner MinIO).

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  `e2e.py all` : sans en-têtes → 403 `role` ; justification trop courte → 403 `reason` ; refus audités.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  `e2e.py all` : 200, contenu masqué (aucune IP, aucun sujet ni acteur en clair), preuve Merkle vérifiée à la
  main, partie `custody` avec `chain_valid: true`.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  `e2e.py all` : une approbation → `decrypted: false` ; deux → contenu déchiffré ; audit `allowed` et `denied`.
- [x] export massif refusé
  `e2e.py all` : `limit=1000` → 403, page 6 → 403, `format=csv` → 403, refus audités.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  `e2e.py all` : plus de déchiffrement possible, clé détruite, racines Merkle et chaîne valides.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  `e2e.py all` : sans jeton → 401, sans approbations → 403, puis succès ; `/privacy/status` montre la preuve.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  `e2e.py all` : chaîne d'audit recalculée ligne par ligne ; War Room 22/22 requêtes avec données.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  `preuves/panels-jury.txt` : toutes les requêtes du tableau G ont des données.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  Zéro `500` et zéro lot perdu : 1 800/1 800 lots en `202`, 14 851 ev/s atteints (`preuves/load-15k.json`).
  **p99 non atteint sur notre machine** : histogramme serveur `hk_ingestion_seconds`, 56 % des lots sous 50 ms,
  p99 entre 0,5 et 1 s (`preuves/load-15k-server-histogram.txt`). Voir « Limites connues » du README.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  `preuves/load-peak.json` : 1 500/1 500 lots en `202`. Pendant le pic, lots à PoW 6-7 bits : 429, 429, 429, 429
  puis 202 quand la fenêtre est repassée sous 20 000 (`preuves/e2e-peakprobe-during.json`) ; après le pic, 202
  (`preuves/e2e-peakprobe-after.json`). `/health` : 171,9 ms au pire (`preuves/peak-watch.txt`).
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  `validate.py` : `live_metrics` et `live_metrics_dashboard` PASS, aucune absente ; War Room 22/22.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  107 requêtes sur 117 avec données. Les 10 vides sont les panneaux cAdvisor (`container_*`), vides sur notre
  machine de test : à vérifier sur la machine du jury.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  `validate.py --base-url` : PASS. `preflight --stage final` : PASS sur tous les points sauf les cases encore
  non cochées de ce fichier.
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  `preuves/archive-fresh-start.txt` : zip décompressé dans un dossier neuf, image construite sans réseau,
  `healthy` après 9 s ; `e2e.py all` y passe 79/79 et `api/tests` 5/5.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  README rempli ; l'archive de test ne contient ni `.env` ni fichier `.pem` ; `preflight` : `fichiers_secrets` PASS.
