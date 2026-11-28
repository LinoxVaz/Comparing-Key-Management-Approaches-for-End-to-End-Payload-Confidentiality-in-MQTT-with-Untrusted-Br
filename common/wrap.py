"""Per-member key wrapping (spec §6.1): X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM.

ECIES-style: every wrap uses a fresh ephemeral X25519 key, so the server needs no long-term
wrapping key of its own. The KEK derivation (HKDF info) and the AEAD AAD bind the recipient id
and the kid, so a wrapped key cannot be replayed to another member or another epoch.

Blob layout: eph_pub (32) || nonce (12) || AES-GCM(kek, nonce, dek, aad=kid) (32 + 16 tag).
Used by gk-server (push) and, from P3, by the KAS (on-demand) - the same wrap for both.
"""
from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_INFO_PREFIX = b"ztt-wrap-v1|"
_PUB = 32
_NONCE = 12
WRAP_OVERHEAD = _PUB + _NONCE + 16


def _kek(shared: bytes, recipient_id: str, kid: str) -> bytes:
    info = _INFO_PREFIX + recipient_id.encode() + b"|" + kid.encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)


def wrap_key(dek: bytes, recipient_pub: X25519PublicKey, recipient_id: str, kid: str) -> bytes:
    eph = X25519PrivateKey.generate()
    kek = _kek(eph.exchange(recipient_pub), recipient_id, kid)
    nonce = os.urandom(_NONCE)
    ct = AESGCM(kek).encrypt(nonce, dek, kid.encode())
    return eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) + nonce + ct


def unwrap_key(blob: bytes, recipient_priv: X25519PrivateKey, recipient_id: str, kid: str) -> bytes:
    if len(blob) <= WRAP_OVERHEAD:
        raise ValueError("wrapped key too short")
    try:
        eph_pub = X25519PublicKey.from_public_bytes(blob[:_PUB])
        nonce, ct = blob[_PUB:_PUB + _NONCE], blob[_PUB + _NONCE:]
        kek = _kek(recipient_priv.exchange(eph_pub), recipient_id, kid)
        return AESGCM(kek).decrypt(nonce, ct, kid.encode())
    except Exception as exc:
        raise ValueError(f"unwrap failed: {type(exc).__name__}") from exc
