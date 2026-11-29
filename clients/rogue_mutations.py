"""Rogue message mutations for the S3 suite (spec §9).

The rogue sees exactly what the broker sees: CBOR-encoded COSE messages whose *protected
headers are readable* (publisher_id, seq, ts_ns) but whose payload is encrypted. Every
mutation works on the decoded structure and re-encodes it, so the failure under test happens
in the crypto/validation step, not in CBOR parsing.

Expected rejection reasons (DECISIONS P0/P2a): header fields are covered by the signature, so
any change is ``bad_signature``; a message re-signed with the rogue's own CA-issued key is
``unknown_publisher``; a genuine message moved to another topic is ``replay`` for every live
subscriber (it already saw the original; the AAD topic binding is pinned by unit tests).
"""
from __future__ import annotations

import time

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MUTATIONS: dict[str, str] = {
    "ct_bitflip": "bad_signature",
    "sig_bitflip": "bad_signature",
    "seq_modified": "bad_signature",
    "kid_modified": "bad_signature",
    "resigned_rogue": "unknown_publisher",
    "forged_as_publisher": "bad_signature",  # rogue's own key, claiming to be the publisher
    "moved_topic": "replay",
    "replay": "replay",
}
KEY_MSG_AS_TELEMETRY = ("key_msg_as_telemetry", "malformed")  # abe only
_KID_LABEL = 4


def mutate_sign1(data: bytes, fn) -> bytes:
    """fn mutates [protected_bstr, unprotected_map, payload, signature] in place."""
    tag = cbor2.loads(data)
    parts = list(tag.value)
    fn(parts)
    return cbor2.dumps(cbor2.CBORTag(tag.tag, parts))


def mutate_protected(parts: list, index: int, fn) -> None:
    hdr = cbor2.loads(parts[index]) if parts[index] else {}
    fn(hdr)
    parts[index] = cbor2.dumps(hdr)


def mutate_inner(parts: list, fn) -> None:
    """fn mutates the Encrypt0 [protected_bstr, unprotected_map, ciphertext] in place."""
    inner = cbor2.loads(parts[2])
    inner_parts = list(inner.value)
    fn(inner_parts)
    parts[2] = cbor2.dumps(cbor2.CBORTag(inner.tag, inner_parts))


def flip_bit(b: bytes, index: int = 0) -> bytes:
    return b[:index] + bytes([b[index] ^ 0x01]) + b[index + 1:]


def _outer_header(data: bytes) -> dict | None:
    try:
        tag = cbor2.loads(data)
        hdr = cbor2.loads(tag.value[0])
        return hdr if isinstance(hdr, dict) else None
    except Exception:
        return None


def outer_seq(data: bytes) -> int | None:
    hdr = _outer_header(data)
    seq = hdr.get("seq") if hdr else None
    return seq if isinstance(seq, int) else None


def outer_publisher(data: bytes) -> str | None:
    hdr = _outer_header(data)
    pub = hdr.get("publisher_id") if hdr else None
    return pub if isinstance(pub, str) else None


def ct_bitflip(data: bytes) -> bytes:
    def flip(inner_parts):
        inner_parts[2] = flip_bit(inner_parts[2])
    return mutate_sign1(data, lambda parts: mutate_inner(parts, flip))


def sig_bitflip(data: bytes) -> bytes:
    def flip(parts):
        parts[3] = flip_bit(parts[3])
    return mutate_sign1(data, flip)


def seq_modified(data: bytes, new_seq: int) -> bytes:
    return mutate_sign1(data, lambda parts: mutate_protected(parts, 0, lambda h: h.update(seq=new_seq)))


def kid_modified(data: bytes) -> bytes:
    def change(hdr):
        approach, topic, epoch, version = hdr[_KID_LABEL].decode().split(":")
        hdr[_KID_LABEL] = f"{approach}:{topic}:{int(epoch) + 1000}:{version}".encode()
    return mutate_sign1(data, lambda parts: mutate_inner(parts, lambda ip: mutate_protected(ip, 0, change)))


def resign_as(data: bytes, sign_key: Ed25519PrivateKey, publisher_id: str) -> bytes:
    """Keep the (encrypted) inner payload and the seq, but sign with the rogue's own key under
    its own identity: a CA-issued but unauthorized publisher."""
    from common.envelope import sign_only

    hdr = _outer_header(data) or {}
    payload = cbor2.loads(data).value[2]
    return sign_only(payload, sign_key, publisher_id, int(hdr.get("seq", 0)),
                     int(hdr.get("ts_ns", time.time_ns())))
