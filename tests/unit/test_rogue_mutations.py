"""Every rogue mutation, fed through the real receiver after the genuine message, is rejected
with exactly the expected reason, carrying the injection's (publisher_id, seq)."""
import asyncio
import os

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from clients import rogue_mutations as rm
from common.pipeline import ProtectedReceiver, ProtectedSender, Rejected
from common.replay import ReplayGuard
from common.telemetry import build_payload
from common.trust import PublisherTrust
from keyproviders.static import StaticKeyProvider
from pki.init_pki import generate

TOPIC = "telemetry/s0"
KID = "gk:telemetry/s0:0:0"
AES = {KID: os.urandom(32)}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    root = tmp_path_factory.mktemp("rogue")
    generate(root, 1)
    key = lambda c: load_pem_private_key((root / c / c / "sign.key").read_bytes(), None)
    full = PublisherTrust.from_dir(root / "public", root / "ca-private" / "ca.crt")
    sender = ProtectedSender(StaticKeyProvider(AES, current_kid=KID), key("publisher"), "publisher",
                             lambda e, **f: None)
    return {"sender": sender, "rogue_key": key("rogue"),
            "trust": PublisherTrust({"publisher": full.get("publisher")})}


def _receive(world, items):
    results = []
    rx = ProtectedReceiver(StaticKeyProvider(AES), world["trust"], ReplayGuard(1024), results.append,
                           lambda e, **f: None, pending_limit=100, key_wait_timeout_s=1)

    async def go():
        for topic, data in items:
            await rx.receive(topic, data)
        await rx.drain()

    asyncio.run(go())
    return results


def _mutated(world, name, genuine):
    if name == "ct_bitflip":
        return TOPIC, rm.ct_bitflip(genuine)
    if name == "sig_bitflip":
        return TOPIC, rm.sig_bitflip(genuine)
    if name == "seq_modified":
        return TOPIC, rm.seq_modified(genuine, 10**12)
    if name == "kid_modified":
        return TOPIC, rm.kid_modified(genuine)
    if name == "resigned_rogue":
        return TOPIC, rm.resign_as(genuine, world["rogue_key"], "rogue")
    if name == "forged_as_publisher":
        return TOPIC, rm.resign_as(genuine, world["rogue_key"], "publisher")
    if name == "moved_topic":
        return "telemetry/s1", genuine
    if name == "replay":
        return TOPIC, genuine
    raise AssertionError(name)


@pytest.mark.parametrize("name", sorted(rm.MUTATIONS))
def test_each_mutation_yields_expected_reason(world, name):
    genuine = world["sender"].protect(TOPIC, 5, build_payload("r1", 1, 5, 256))
    topic, data = _mutated(world, name, genuine)
    first, second = _receive(world, [(TOPIC, genuine), (topic, data)])
    assert not isinstance(first, Rejected)
    assert isinstance(second, Rejected) and second.reason == rm.MUTATIONS[name]
    assert (second.publisher_id, second.seq) == (rm.outer_publisher(data), rm.outer_seq(data))


def test_outer_header_readable_by_attacker(world):
    genuine = world["sender"].protect(TOPIC, 42, build_payload("r1", 1, 42, 256))
    assert rm.outer_seq(genuine) == 42 and rm.outer_publisher(genuine) == "publisher"
    assert rm.outer_seq(b"junk") is None and rm.outer_publisher(b"junk") is None


def test_mutation_table_matches_spec():
    assert rm.MUTATIONS == {
        "ct_bitflip": "bad_signature", "sig_bitflip": "bad_signature",
        "seq_modified": "bad_signature", "kid_modified": "bad_signature",
        "resigned_rogue": "unknown_publisher", "forged_as_publisher": "bad_signature",
        "moved_topic": "replay", "replay": "replay",
    }


def test_integration_test_mutation_list_in_sync():
    import ast
    from pathlib import Path
    src = (Path(__file__).parents[1] / "integration" / "test_s_suite.py").read_text(encoding="utf-8")
    listed = next(ast.literal_eval(n.value) for n in ast.parse(src).body
                  if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "MUTATIONS")
    assert listed == list(rm.MUTATIONS)
