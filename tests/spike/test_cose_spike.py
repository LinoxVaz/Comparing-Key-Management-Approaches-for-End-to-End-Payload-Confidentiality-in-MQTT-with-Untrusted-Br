"""M0 spike: pycose builds Sign1(Encrypt0) and reads it back (spec §7.1).

The real envelope lives in common/envelope.py (P2a); this module pins the
pycose API facts it will rely on, including how tampering surfaces.
"""
import os
import time

import cbor2
import pytest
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

TOPIC = "telemetry/t1"
KID_STR = "gk:telemetry/t1:0:0"
PUBLISHER_ID = "publisher"
PLAINTEXT = b'{"msg_id":"x","sensor":"s1","value":1.0}'


class VerifyFailed(Exception):
    pass


class DecryptFailed(Exception):
    pass


def _okp_private(sk: Ed25519PrivateKey) -> OKPKey:
    d = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    x = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return OKPKey(crv=Ed25519, d=d, x=x)


def _okp_public(pk: Ed25519PublicKey) -> OKPKey:
    return OKPKey(crv=Ed25519, x=pk.public_bytes(Encoding.Raw, PublicFormat.Raw))


def _protect(aes_key: bytes, sign_key: Ed25519PrivateKey, topic: str, kid: str,
             seq: int, plaintext: bytes) -> bytes:
    inner = Enc0Message(
        phdr={Algorithm: A256GCM, KID: kid.encode()},
        uhdr={IV: os.urandom(12)},
        payload=plaintext,
        external_aad=topic.encode(),
    )
    inner.key = SymmetricKey(k=aes_key)
    outer = Sign1Message(
        phdr={Algorithm: EdDSA, "publisher_id": PUBLISHER_ID, "seq": seq,
              "ts_ns": time.time_ns()},
        payload=inner.encode(),
    )
    outer.key = _okp_private(sign_key)
    return outer.encode()


def _unprotect(aes_key: bytes, verify_key: Ed25519PublicKey, topic: str,
               data: bytes) -> tuple[dict, bytes, bytes]:
    """Return (outer protected header, inner kid bytes, plaintext); raise on any failure."""
    outer = CoseMessage.decode(data)
    outer.key = _okp_public(verify_key)
    try:
        ok = outer.verify_signature()
    except Exception as exc:
        raise VerifyFailed(str(exc)) from exc
    if not ok:
        raise VerifyFailed("bad signature")
    hdr = {k if isinstance(k, str) else k.fullname: v for k, v in outer.phdr.items()}

    inner = CoseMessage.decode(outer.payload)
    inner.key = SymmetricKey(k=aes_key)
    inner.external_aad = topic.encode()
    try:
        pt = inner.decrypt()
    except Exception as exc:
        raise DecryptFailed(str(exc)) from exc
    return hdr, inner.phdr[KID], pt


@pytest.fixture
def keys():
    return os.urandom(32), Ed25519PrivateKey.generate()


def _mutate_sign1(data: bytes, fn) -> bytes:
    """Decode the CBOR structure (tag 18: [protected, unprotected, payload, signature]),
    let fn mutate the list, re-encode. Keeps failures in the crypto checks, not CBOR parsing."""
    tag = cbor2.loads(data)
    parts = list(tag.value)
    fn(parts)
    return cbor2.dumps(cbor2.CBORTag(tag.tag, parts))


def _flip_bit(b: bytes, index: int = 0) -> bytes:
    return b[:index] + bytes([b[index] ^ 0x01]) + b[index + 1:]


def test_sign1_encrypt0_roundtrip(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 7, PLAINTEXT)
    hdr, kid, pt = _unprotect(aes, sk.public_key(), TOPIC, data)
    assert pt == PLAINTEXT
    assert hdr["seq"] == 7
    assert hdr["publisher_id"] == PUBLISHER_ID
    assert isinstance(hdr["ts_ns"], int)
    assert kid == KID_STR.encode()


def test_kid_uses_standard_cose_kid_label(keys):
    """kid must sit under COSE header label 4 so every message is self-describing (§6)."""
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 7, PLAINTEXT)
    inner = cbor2.loads(cbor2.loads(data).value[2])
    inner_protected = cbor2.loads(inner.value[0])
    assert inner_protected[4] == KID_STR.encode()


def test_seq_uint64_max_roundtrip(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 2**64 - 1, PLAINTEXT)
    hdr, _, _ = _unprotect(aes, sk.public_key(), TOPIC, data)
    assert hdr["seq"] == 2**64 - 1


def test_ciphertext_bitflip_fails_verify(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 1, PLAINTEXT)

    def flip_inner_ciphertext(parts):
        inner = cbor2.loads(parts[2])
        inner_parts = list(inner.value)
        inner_parts[2] = _flip_bit(inner_parts[2])
        parts[2] = cbor2.dumps(cbor2.CBORTag(inner.tag, inner_parts))

    with pytest.raises(VerifyFailed):
        _unprotect(aes, sk.public_key(), TOPIC, _mutate_sign1(data, flip_inner_ciphertext))


def test_signature_bitflip_fails_verify(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 1, PLAINTEXT)

    def flip_sig(parts):
        parts[3] = _flip_bit(parts[3])

    with pytest.raises(VerifyFailed):
        _unprotect(aes, sk.public_key(), TOPIC, _mutate_sign1(data, flip_sig))


def test_protected_header_tamper_fails_verify(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 1, PLAINTEXT)

    def bump_seq(parts):
        hdr = cbor2.loads(parts[0])
        hdr["seq"] = 2
        parts[0] = cbor2.dumps(hdr)

    with pytest.raises(VerifyFailed):
        _unprotect(aes, sk.public_key(), TOPIC, _mutate_sign1(data, bump_seq))


def test_verify_with_wrong_key_fails(keys):
    aes, sk = keys
    rogue = Ed25519PrivateKey.generate()
    data = _protect(aes, rogue, TOPIC, KID_STR, 1, PLAINTEXT)
    with pytest.raises(VerifyFailed):
        _unprotect(aes, sk.public_key(), TOPIC, data)


def test_wrong_topic_aad_fails(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 1, PLAINTEXT)
    with pytest.raises(DecryptFailed):
        _unprotect(aes, sk.public_key(), "telemetry/t2", data)


def test_wrong_key_fails(keys):
    aes, sk = keys
    data = _protect(aes, sk, TOPIC, KID_STR, 1, PLAINTEXT)
    with pytest.raises(DecryptFailed):
        _unprotect(os.urandom(32), sk.public_key(), TOPIC, data)
