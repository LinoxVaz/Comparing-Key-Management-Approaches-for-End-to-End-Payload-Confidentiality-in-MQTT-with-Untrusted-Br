"""Protected message format (spec §7.1): COSE_Sign1( COSE_Encrypt0 ).

Inner Encrypt0: alg A256GCM, random 96-bit IV, protected kid (label 4), external AAD = topic.
Outer Sign1:    alg EdDSA (Ed25519), protected publisher_id, seq (uint64), ts_ns.

The subscriber side is split into steps so the receiver can apply them in the spec's order
(verify -> replay -> key -> decrypt) and map each failure to its rejection reason.
Algorithms are pinned: anything other than EdDSA / A256GCM is Malformed (no alg confusion).
"""
from __future__ import annotations

import functools
import os
import time
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pycose.algorithms import A256GCM, EdDSA
from pycose.headers import IV, KID, Algorithm
from pycose.keys import OKPKey, SymmetricKey
from pycose.keys.curves import Ed25519
from pycose.messages import CoseMessage, Enc0Message, Sign1Message

UINT64_MAX = 2**64 - 1
IV_BYTES = 12
HDR_PUBLISHER = "publisher_id"
HDR_SEQ = "seq"
HDR_TS = "ts_ns"
HDR_TYPE = "type"  # absent on telemetry; "key" on CP-ABE key messages (domain separation)
TELEMETRY_TYPE = "telemetry"


class EnvelopeError(Exception):
    pass


class Malformed(EnvelopeError):
    pass


class BadSignature(EnvelopeError):
    pass


class DecryptFailed(EnvelopeError):
    pass


# cryptography key objects are not hashable, so the pycose key wrappers are cached by raw
# key bytes. Same cost for every approach (fairness rule 1).
@functools.lru_cache(maxsize=64)
def _okp_from_raw(x: bytes, d: bytes | None) -> OKPKey:
    return OKPKey(crv=Ed25519, x=x, d=d) if d is not None else OKPKey(crv=Ed25519, x=x)


def _okp_private(sk: Ed25519PrivateKey) -> OKPKey:
    d = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return _okp_from_raw(sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), d)


def _okp_public(pk: Ed25519PublicKey) -> OKPKey:
    return _okp_from_raw(pk.public_bytes(Encoding.Raw, PublicFormat.Raw), None)


def _is_uint(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= UINT64_MAX


def seal(aes_key: bytes, kid: str, topic: str, plaintext: bytes, sign_key: Ed25519PrivateKey,
         publisher_id: str, seq: int, ts_ns: int, timings: dict | None = None) -> bytes:
    if not _is_uint(seq):
        raise ValueError(f"seq must be a uint64, got {seq!r}")
    t0 = time.perf_counter_ns()
    inner = Enc0Message(
        phdr={Algorithm: A256GCM, KID: kid.encode("utf-8")},
        uhdr={IV: os.urandom(IV_BYTES)},
        payload=plaintext,
        external_aad=topic.encode("utf-8"),
    )
    inner.key = SymmetricKey(k=aes_key)
    inner_bytes = inner.encode()
    t1 = time.perf_counter_ns()
    outer = Sign1Message(
        phdr={Algorithm: EdDSA, HDR_PUBLISHER: publisher_id, HDR_SEQ: seq, HDR_TS: ts_ns},
        payload=inner_bytes,
    )
    outer.key = _okp_private(sign_key)
    data = outer.encode()
    if timings is not None:
        timings["encrypt"] = t1 - t0
        timings["sign"] = time.perf_counter_ns() - t1
    return data


def sign_only(payload: bytes, sign_key: Ed25519PrivateKey, publisher_id: str, seq: int,
              ts_ns: int, msg_type: str | None = None) -> bytes:
    """A Sign1 with the same protected headers as a telemetry message, for control messages
    that travel through the broker (CP-ABE key messages). Opened with open_signed + verify."""
    if not _is_uint(seq):
        raise ValueError(f"seq must be a uint64, got {seq!r}")
    msg = Sign1Message(
        phdr={Algorithm: EdDSA, HDR_PUBLISHER: publisher_id, HDR_SEQ: seq, HDR_TS: ts_ns,
              **({HDR_TYPE: msg_type} if msg_type is not None else {})},
        payload=payload,
    )
    msg.key = _okp_private(sign_key)
    return msg.encode()


@dataclass
class SignedMessage:
    publisher_id: str
    seq: int
    ts_ns: int
    payload: bytes
    _msg: Sign1Message = field(repr=False)
    msg_type: str = TELEMETRY_TYPE


def open_signed(data: bytes) -> SignedMessage:
    """Decode the outer Sign1 and validate its headers. Does NOT verify the signature."""
    try:
        msg = CoseMessage.decode(data)
    except Exception as exc:
        raise Malformed(f"not a COSE message: {exc}") from exc
    if not isinstance(msg, Sign1Message):
        raise Malformed(f"expected Sign1, got {type(msg).__name__}")
    phdr = msg.phdr
    if phdr.get(Algorithm) is not EdDSA:
        raise Malformed("outer alg is not EdDSA")
    publisher_id, seq, ts_ns = phdr.get(HDR_PUBLISHER), phdr.get(HDR_SEQ), phdr.get(HDR_TS)
    if not isinstance(publisher_id, str) or not publisher_id:
        raise Malformed("missing publisher_id")
    if not _is_uint(seq):
        raise Malformed("missing or out-of-range seq")
    if not _is_uint(ts_ns):
        raise Malformed("missing or invalid ts_ns")
    if not isinstance(msg.payload, bytes):
        raise Malformed("missing payload")
    msg_type = phdr.get(HDR_TYPE, TELEMETRY_TYPE)
    if not isinstance(msg_type, str):
        raise Malformed("invalid message type")
    return SignedMessage(publisher_id, seq, ts_ns, msg.payload, msg, msg_type)


def verify(msg: SignedMessage, public_key: Ed25519PublicKey) -> None:
    try:
        msg._msg.key = _okp_public(public_key)
        ok = msg._msg.verify_signature()
    except Exception as exc:
        raise BadSignature(str(exc)) from exc
    if ok is not True:
        raise BadSignature("signature does not verify")


def open_encrypted(payload: bytes) -> tuple[str, Enc0Message]:
    try:
        enc0 = CoseMessage.decode(payload)
    except Exception as exc:
        raise Malformed(f"inner is not a COSE message: {exc}") from exc
    if not isinstance(enc0, Enc0Message):
        raise Malformed(f"expected Encrypt0, got {type(enc0).__name__}")
    if enc0.phdr.get(Algorithm) is not A256GCM:
        raise Malformed("inner alg is not A256GCM")
    raw_kid = enc0.phdr.get(KID)
    if not isinstance(raw_kid, bytes) or not raw_kid:
        raise Malformed("missing kid")
    try:
        kid = raw_kid.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Malformed("kid is not UTF-8") from exc
    iv = enc0.uhdr.get(IV)
    if not isinstance(iv, bytes) or len(iv) != IV_BYTES:
        raise Malformed("missing or invalid IV")
    return kid, enc0


def decrypt(enc0: Enc0Message, aes_key: bytes, topic: str) -> bytes:
    try:
        enc0.key = SymmetricKey(k=aes_key)
        enc0.external_aad = topic.encode("utf-8")
        return enc0.decrypt()
    except Exception as exc:
        raise DecryptFailed(str(exc)) from exc
