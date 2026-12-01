import os

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from clients.rogue import plan_injections
from clients.rogue_mutations import MUTATIONS, outer_publisher, outer_seq
from common.abe import sign_key_message
from common.capture import read_capture, write_capture
from common.pipeline import ProtectedSender
from common.telemetry import build_payload
from keyproviders.static import StaticKeyProvider
from pki.init_pki import generate

KID = "abe:telemetry/s0:0:0"


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    root = tmp_path_factory.mktemp("rg")
    generate(root, 1)
    key = lambda c: load_pem_private_key((root / c / c / "sign.key").read_bytes(), None)
    return key("publisher"), key("rogue")


def _captured(pub_key, n=40):
    sender = ProtectedSender(StaticKeyProvider({KID: os.urandom(32)}, current_kid=KID), pub_key,
                             "publisher", lambda e, **f: None)
    caps = [("telemetry/s0", sender.protect("telemetry/s0", s, build_payload("r1", 1, s, 256)))
            for s in range(n)]
    caps.insert(3, (f"keys/telemetry/s0/{KID}", sign_key_message(KID, b"ct", pub_key, "publisher", 0)))
    return caps


def test_capture_file_roundtrip(tmp_path):
    records = [("telemetry/s0", b"\x00\xffbinary"), ("keys/telemetry/s0/k", b""), ("t", b"x" * 70000)]
    path = tmp_path / "capture" / "broker-view.bin"
    write_capture(path, records)
    assert read_capture(path) == records


def test_plan_injections_unique_correlation(keys):
    pub_key, rogue_key = keys
    plan = plan_injections(_captured(pub_key), "gk", rogue_key)
    assert {i.mutation for i in plan} == set(MUTATIONS)
    ids = [(i.publisher_id, i.seq) for i in plan]
    assert len(set(ids)) == len(ids)
    by = {i.mutation: i for i in plan}
    assert by["seq_modified"].seq >= 10**12
    assert by["resigned_rogue"].publisher_id == "rogue"
    assert by["moved_topic"].topic == "telemetry/s1"
    for i in plan:
        assert i.expected == MUTATIONS[i.mutation]
        assert (outer_publisher(i.payload), outer_seq(i.payload)) == (i.publisher_id, i.seq)
        assert i.seq >= 10  # never collides with key epochs (abe key-message seq)


def test_plan_abe_adds_key_message_and_tls_only_injects_nothing(keys):
    pub_key, rogue_key = keys
    abe_plan = plan_injections(_captured(pub_key), "abe", rogue_key)
    (km,) = [i for i in abe_plan if i.mutation == "key_msg_as_telemetry"]
    assert km.topic == "telemetry/s0" and km.expected == "malformed" and km.seq == 0
    assert plan_injections(_captured(pub_key), "tls_only", rogue_key) == []


def test_plan_uses_most_recent_messages_as_bases(keys):
    pub_key, rogue_key = keys
    plan = plan_injections(_captured(pub_key, n=40), "gk", rogue_key)
    bases = [i.seq for i in plan if i.mutation not in ("seq_modified", "resigned_rogue")]
    assert min(bases) >= 40 - len(MUTATIONS)  # never the oldest captures


def test_plan_needs_enough_captured_messages(keys):
    pub_key, rogue_key = keys
    assert plan_injections(_captured(pub_key, n=5), "gk", rogue_key) == []
