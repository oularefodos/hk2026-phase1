"""Per-subject encryption, for crypto-erasure (SUJET.md parts 3 and 5).

Two layers, like a password manager:
  * KEK (key-encryption key): derived from HK_MASTER_KEY, never stored anywhere.
  * DEK (data key): 32 random bytes, ONE per subject. Stored only wrapped (AES-GCM with the KEK)
    in subject_keys.wrapped_key. It encrypts the personal fields of that subject's events.
Erasing a subject = setting wrapped_key to NULL: every copy of its data (N1, N2, N3) stays
byte-for-byte identical, but nobody can decrypt it any more.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import hklib

KEK_INFO = b"hk2026/kek/v1"


def derive_kek(master_key: str) -> bytes:
    """HKDF-like derivation (HMAC-SHA256) of a 256-bit KEK from the master key string."""
    return hmac.new(master_key.encode("utf-8"), KEK_INFO, hashlib.sha256).digest()


def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def wrap_dek(kek: bytes, dek: bytes, subject_pseudo: str) -> bytes:
    """nonce (12 bytes) || AES-GCM(KEK, DEK), bound to the subject pseudonym (AAD)."""
    nonce = os.urandom(12)
    return nonce + AESGCM(kek).encrypt(nonce, dek, subject_pseudo.encode("ascii"))


def unwrap_dek(kek: bytes, wrapped: bytes, subject_pseudo: str) -> bytes:
    return AESGCM(kek).decrypt(wrapped[:12], wrapped[12:], subject_pseudo.encode("ascii"))


def key_ref(subject_pseudo: str, wrapped: bytes) -> str:
    """Public reference of a wrapped key (used in the erasure proof): reveals nothing about the key."""
    return hklib.sha256_hex(subject_pseudo.encode("ascii") + b"|" + wrapped)[:32]


def seal(aead: AESGCM, personal: dict, log_id: str) -> str:
    """Encrypt the personal fields of one event. Output: base64(nonce || ciphertext)."""
    nonce = os.urandom(12)
    ciphertext = aead.encrypt(nonce, hklib.canonical_json(personal), log_id.encode("ascii"))
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def unseal(aead: AESGCM, sealed: str, log_id: str) -> dict:
    raw = base64.b64decode(sealed)
    return json.loads(aead.decrypt(raw[:12], raw[12:], log_id.encode("ascii")))
