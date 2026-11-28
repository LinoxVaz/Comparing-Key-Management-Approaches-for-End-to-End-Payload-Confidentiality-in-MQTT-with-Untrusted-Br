import os
import time

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from common.envelope import (
    BadSignature,
    DecryptFailed,
    Malformed,
    decrypt,
    open_encrypted,
    open_signed,
    seal,
    verify,
)
from tests.unit.cose_helpers import flip_bit, mutate_inner, mutate_protected, mutate_sign1

TOPIC = "telemetry/s0"
KID_STR = "gk:telemetry/s0:0:0"
PT = b'{"msg_id":"m","seq":0}'


@pytest.fixture
def keys():
    return os.urandom(32), Ed25519PrivateKey.generate()


def _seal(aes, sk, seq=0, kid=KID_STR, topic=TOPIC, pt=PT, **kw):
    return seal(aes, kid, topic, pt, sk, "publisher", seq, time.time_ns(), **kw)


def test_seal_open_roundtrip(keys):
    aes, sk = keys
    data = _seal(aes, sk, seq=7)
    msg = open_signed(data)
    assert (msg.publisher_id, msg.seq) == ("publisher", 7)
    assert isinstance(msg.ts_ns, int)
    verify(msg, sk.public_key())
    kid, enc0 = open_encrypted(msg.payload)
    assert kid == KID_STR
    assert decrypt(enc0, aes, TOPIC) == PT


def test_kid_under_cose_label_4(keys):
    aes, sk = keys
    inner = cbor2.loads(cbor2.loads(_seal(aes, sk)).value[2])
    assert cbor2.loads(inner.value[0])[4] == KID_STR.encode()


def test_seq_uint64_bounds(keys):
    aes, sk = keys
    assert open_signed(_seal(aes, sk, seq=2**64 - 1)).seq == 2**64 - 1
    for bad in (-1, 2**64):
        with pytest.raises(ValueError):
            _seal(aes, sk, seq=bad)


def test_timings_filled(keys):
    aes, sk = keys
    t = {}
    _seal(aes, sk, timings=t)
    assert t["encrypt"] > 0 and t["sign"] > 0


@pytest.mark.parametrize("data", [b"", b"\x00", cbor2.dumps([1, 2]), cbor2.dumps(cbor2.CBORTag(18, [1]))])
def test_garbage_is_malformed(data):
    with pytest.raises(Malformed):
        open_signed(data)


def test_encrypt0_at_top_level_is_malformed(keys):
    aes, sk = keys
    inner = cbor2.loads(_seal(aes, sk)).value[2]
    with pytest.raises(Malformed):
        open_signed(inner)


def test_missing_header_is_malformed(keys):
    aes, sk = keys
    data = mutate_sign1(_seal(aes, sk), lambda p: mutate_protected(p, 0, lambda h: h.pop("seq")))
    with pytest.raises(Malformed):
        open_signed(data)


@pytest.mark.parametrize("bad_seq", [-1, 2**64, "1"])
def test_out_of_range_seq_is_malformed(keys, bad_seq):
    aes, sk = keys
    data = mutate_sign1(_seal(aes, sk), lambda p: mutate_protected(p, 0, lambda h: h.update(seq=bad_seq)))
    with pytest.raises(Malformed):
        open_signed(data)


def test_alg_confusion_is_malformed(keys):
    aes, sk = keys
    outer_es256 = mutate_sign1(_seal(aes, sk), lambda p: mutate_protected(p, 0, lambda h: h.update({1: -7})))
    with pytest.raises(Malformed):
        open_signed(outer_es256)

    inner_a128 = mutate_sign1(
        _seal(aes, sk), lambda p: mutate_inner(p, lambda ip: mutate_protected(ip, 0, lambda h: h.update({1: 1}))))
    with pytest.raises(Malformed):
        open_encrypted(open_signed(inner_a128).payload)


def test_missing_kid_or_iv_is_malformed(keys):
    aes, sk = keys
    no_kid = mutate_sign1(_seal(aes, sk), lambda p: mutate_inner(p, lambda ip: mutate_protected(ip, 0, lambda h: h.pop(4))))
    with pytest.raises(Malformed):
        open_encrypted(open_signed(no_kid).payload)

    def drop_iv(ip):
        ip[1] = {}
    no_iv = mutate_sign1(_seal(aes, sk), lambda p: mutate_inner(p, drop_iv))
    with pytest.raises(Malformed):
        open_encrypted(open_signed(no_iv).payload)


def _ct_flip(p):
    def f(ip):
        ip[2] = flip_bit(ip[2])
    mutate_inner(p, f)


def _sig_flip(p):
    p[3] = flip_bit(p[3])


def _seq_bump(p):
    mutate_protected(p, 0, lambda h: h.update(seq=h["seq"] + 1))


def _kid_change(p):
    mutate_inner(p, lambda ip: mutate_protected(ip, 0, lambda h: h.update({4: b"gk:telemetry/s0:9:0"})))


@pytest.mark.parametrize("mutation", [_ct_flip, _sig_flip, _seq_bump, _kid_change])
def test_tampering_breaks_signature(keys, mutation):
    aes, sk = keys
    msg = open_signed(mutate_sign1(_seal(aes, sk), mutation))
    with pytest.raises(BadSignature):
        verify(msg, sk.public_key())


def test_wrong_key_bad_signature(keys):
    aes, sk = keys
    msg = open_signed(_seal(aes, Ed25519PrivateKey.generate()))
    with pytest.raises(BadSignature):
        verify(msg, sk.public_key())


def test_wrong_topic_or_key_decrypt_failed(keys):
    aes, sk = keys
    _, enc0 = open_encrypted(open_signed(_seal(aes, sk)).payload)
    with pytest.raises(DecryptFailed):
        decrypt(enc0, aes, "telemetry/s1")
    _, enc0 = open_encrypted(open_signed(_seal(aes, sk)).payload)
    with pytest.raises(DecryptFailed):
        decrypt(enc0, os.urandom(32), TOPIC)
