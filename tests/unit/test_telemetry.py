import pytest

from common.telemetry import (
    CANARY_PREFIX,
    MIN_PAYLOAD_BYTES,
    build_payload,
    msg_id_for,
    parse_payload,
)


@pytest.mark.parametrize("size", [256, 1024])
def test_payload_exact_size(size):
    assert len(build_payload("r1", 1, 0, size)) == size


def test_payload_deterministic():
    assert build_payload("r1", 1, 5, 256) == build_payload("r1", 1, 5, 256)
    a = parse_payload(build_payload("r1", 1, 5, 256))
    b = parse_payload(build_payload("r1", 1, 6, 256))
    assert a["msg_id"] != b["msg_id"]


def test_payload_contains_canary():
    p = parse_payload(build_payload("r1", 1, 7, 256))
    assert p["canary"] == f"{CANARY_PREFIX}r1-7"
    assert p["seq"] == 7
    assert p["sensor"] == "s0"
    assert isinstance(p["value"], float)


def test_msg_id_depends_on_seed_and_seq_only():
    assert msg_id_for(1, 7) == msg_id_for(1, 7)
    assert msg_id_for(1, 7) != msg_id_for(2, 7)
    assert parse_payload(build_payload("other-run", 1, 7, 256))["msg_id"] == msg_id_for(1, 7)


def test_build_payload_too_small_raises():
    with pytest.raises(ValueError):
        build_payload("r1", 1, 0, 32)


def test_min_payload_bytes_fits_worst_case():
    build_payload("r" * 64, 2**31, 2**64 - 1, MIN_PAYLOAD_BYTES)
    assert MIN_PAYLOAD_BYTES <= 256


@pytest.mark.parametrize("data", [b"\xff\x00", b"[]", b'{"x":1}', b""])
def test_parse_payload_rejects_non_json(data):
    with pytest.raises(ValueError):
        parse_payload(data)
