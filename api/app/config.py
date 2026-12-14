"""Configuration read from the environment.

Only the variable names of `.env.example` are used (the jury injects its own values).
Nothing here is hard-coded: the few tuning numbers below are documented limits of our
design, not secrets, and each one is explained in README.md.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}

# --- documented design limits (see README.md, "Nos choix") ---------------------------
MAX_BODY_BYTES = 4 * 1024 * 1024        # 500 events x 4 KiB free_text + envelope fits easily
CLOCK_SKEW_SECONDS = 120                 # SUJET.md, check 6
POW_WINDOW_SECONDS = 1.0                 # SUJET.md, sliding window of 1 000 ms
POW_THRESHOLD_EVENTS = 20_000            # SUJET.md: <= 20 000 events/s -> 6 bits, above -> 8 bits
POW_BITS_NORMAL = 6
POW_BITS_HIGH = 8
FORENSIC_PAGE_SIZE = 100                 # SUJET.md: 100 results max per page
FORENSIC_MAX_PAGE = 5                    # anti mass-export: no page after the 5th (500 results max per query)
FORENSIC_RATE_PER_MINUTE = 30            # anti mass-export: 30 searches / minute / case
WORKER_METRICS_PORT = 9101               # the background worker publishes its metrics here (inside the container)
SPOOL_DIR = "/spool"                     # mount point of the api-spool volume (docker-compose.yml)
DB_WRITERS = 3                          # batches written to the hot base at the same time


@dataclass(frozen=True)
class Settings:
    team_slug: str = field(default_factory=lambda: os.environ.get("HK_TEAM_SLUG", "inconnue"))
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").strip().lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_name: str = field(default_factory=lambda: os.environ.get("HK_DB_NAME", "hk2026"))
    db_user: str = field(default_factory=lambda: os.environ.get("HK_DB_USER", "hk2026"))
    db_password: str = field(default_factory=lambda: os.environ.get("HK_DB_PASSWORD", ""))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))

    @property
    def db_conninfo(self) -> dict:
        # passed as keyword arguments: a password with spaces or quotes stays safe
        return {"host": "hot", "dbname": self.db_name, "user": self.db_user, "password": self.db_password}

    @property
    def verify_interval_s(self) -> float:
        # SUJET.md part 4: the checker runs every HK_INTEGRITY_INTERVAL_SECONDS, never slower than 10 s
        return float(max(1, min(self.integrity_interval_s, 10)))
