#!/usr/bin/env python3
"""Ajoute les modes Unix à l'archive produite par KIT/scripts/remettre.py.

Pourquoi : remettre.py fige la date des entrées (2026-01-01) mais n'écrit pas
`external_attr`, donc l'archive ne contient aucun bit de permission. Info-ZIP
`unzip` matérialise alors chaque fichier en 0600 (propriétaire seul), y compris
les fichiers montés dans les conteneurs et le code copié dans l'image. Les
conteneurs tournent sous d'autres UID (hk 10001, nobody, 472) : storage-init
échoue (PermissionError sur /srv/app/__init__.py), Prometheus et Grafana
bouclent (« permission denied » sur prometheus.yml / dashboards.yml), l'API ne
démarre jamais.

Ce script réécrit chaque entrée avec le mode réel du fichier source
(644, +x pour les exécutables comme start.sh), en conservant :
  - le contenu exact produit par remettre.py (octet pour octet),
  - la date figée 2026-01-01 00:00,
  - les noms d'entrées (dossier racine inclus).

Usage (après remettre.py, avant l'envoi de l'empreinte) :
    python3 archive-modes.py hk2026-phase1.zip ../hk2026-phase1
L'empreinte SHA-256 doit être recalculée après ce traitement
(le fichier .sha256 est régénéré par le script).
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    archive, source_root = Path(argv[1]), Path(argv[2])
    if not archive.is_file() or not (source_root / "docker-compose.yml").is_file():
        print("ERREUR : arguments invalides (archive et dossier d'équipe attendus)")
        return 2

    fixed = archive.with_suffix(".fixed.zip")
    written = 0
    with zipfile.ZipFile(archive) as zin, \
         zipfile.ZipFile(fixed, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            entry = Path(info.filename)
            parts = entry.parts
            if len(parts) > 1:
                # remettre.py stocke chaque entrée sous un dossier racine
                # (hk2026-phase1/...) : on le retire pour retrouver le fichier source.
                relative = Path(*parts[1:])
            else:
                relative = entry
            real = source_root / relative
            if not real.is_file():
                print(f"ignoré (absent de la source) : {info.filename}")
                continue
            mode = real.stat().st_mode & 0o777 or 0o644
            new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            new_info.external_attr = (0o100000 | mode) << 16  # S_IFREG + mode
            new_info.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(new_info, zin.read(info))
            written += 1
    if written == 0:
        print("ERREUR : aucune entrée écrite ; archive inchangée.")
        fixed.unlink(missing_ok=True)
        return 1
    fixed.replace(archive)

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sha_file = archive.with_suffix(".sha256")
    sha_file.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(f"Modes corrigés : {archive}")
    print(f"SHA-256        : {digest}  ({sha_file.name} régénéré)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
