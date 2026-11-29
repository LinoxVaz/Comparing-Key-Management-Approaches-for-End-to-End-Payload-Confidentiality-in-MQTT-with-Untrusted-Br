"""M4: abe works end to end, with retained key topics and the two counters (spec §12 M4)."""
from __future__ import annotations

import json

import pytest

from controller.run_experiment import REPO_ROOT, run
from tests.integration.conftest import new_config

pytestmark = pytest.mark.integration

N = 3


def _jsonl(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


@pytest.fixture(scope="module")
def finished(app_image):
    cfg = new_config("abe", approach="abe", duration_s=25, warmup_s=2, rotation_period_s=8,
                     n_subscribers=N, drain_s=3)
    result = run(cfg, [], startup_margin_s=12)
    return result, REPO_ROOT / "results" / cfg.run_id


def _members(results):
    return {i: _jsonl(results / f"sub-authorized-sub-authorized-{i}.jsonl") for i in range(N)}


def test_abe_run_succeeds(finished):
    result, _ = finished
    assert result.ok, result.exit_codes
    assert set(result.exit_codes) == {"publisher", "sub-authorized"}


def test_every_message_accepted_across_rotations(finished):
    _, results = finished
    pub = _jsonl(results / "publisher.jsonl")
    published = {e["msg_id"] for e in pub if e["event"] == "published"}
    assert len(published) >= 240
    assert not [e for e in pub if e["event"] == "publish_skipped"]
    for i, ev in _members(results).items():
        assert {e["msg_id"] for e in ev if e["event"] == "accepted"} == published, f"member {i}"
        assert not [e for e in ev if e["event"] == "rejected"], f"member {i}"


def test_no_user_keys_reissued_on_periodic_rotation(finished):
    _, results = finished
    authority = _jsonl(results / "abe-authority.jsonl")
    keygens = [e for e in authority if e["event"] == "crypto_op" and e["op"] == "abe_keygen"]
    assert len(keygens) == N
    encaps = [e for e in _jsonl(results / "publisher.jsonl")
              if e["event"] == "crypto_op" and e["op"] == "abe_encap"]
    assert len(encaps) >= 3


def test_subscribers_decapsulate_each_kid_once(finished):
    _, results = finished
    for i, ev in _members(results).items():
        kids = {e["kid"] for e in ev if e["event"] == "accepted"}
        decaps = [e for e in ev if e["event"] == "crypto_op" and e["op"] == "abe_decap"]
        assert len(kids) >= 3 and len(decaps) == len(kids), f"member {i}"
        assert all(k.startswith("abe:telemetry/s0:") and k.endswith(":0") for k in kids)


def test_new_kid_messages_wait_for_decap(finished):
    _, results = finished
    for i, ev in _members(results).items():
        kids = {e["kid"] for e in ev if e["event"] == "accepted"}
        waited = [e for e in ev if e["event"] == "buffered" and e["outcome"] == "released"]
        assert {e["kid"] for e in waited} >= kids, f"member {i}"
        assert all(e["wait_ns"] > 0 for e in waited)


def test_key_messages_retained_on_broker_topic(finished):
    _, results = finished
    out = [e for e in _jsonl(results / "publisher.jsonl")
           if e["event"] == "ctrl_bytes" and e["direction"] == "out" and e["path"].startswith("keys/")]
    assert len(out) >= 3 and all(e["path"].startswith("keys/telemetry/s0/abe:") for e in out)
    for ev in _members(results).values():
        assert [e for e in ev if e["event"] == "ctrl_bytes" and e["path"].startswith("keys/")]


def test_canary_never_logged(finished):
    _, results = finished
    assert [p.name for p in results.iterdir() if p.is_file() and b"CANARY-" in p.read_bytes()] == []
