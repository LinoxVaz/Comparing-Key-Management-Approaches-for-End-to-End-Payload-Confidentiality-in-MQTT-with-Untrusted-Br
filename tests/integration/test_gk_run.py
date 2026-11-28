"""M2: the protected pipeline works with gk, across periodic rotations (spec §12 M2)."""
from __future__ import annotations

import json
from collections import Counter

import pytest

from controller.run_experiment import REPO_ROOT, run
from tests.integration.conftest import new_config

pytestmark = pytest.mark.integration

N = 3


def _jsonl(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


@pytest.fixture(scope="module")
def finished(app_image):
    cfg = new_config("gk", approach="gk", duration_s=25, warmup_s=2, rotation_period_s=8,
                     n_subscribers=N, drain_s=3)
    result = run(cfg, [], startup_margin_s=10)
    return result, REPO_ROOT / "results" / cfg.run_id


def _members(results):
    return {i: _jsonl(results / f"sub-authorized-sub-authorized-{i}.jsonl") for i in range(N)}


def test_gk_run_succeeds(finished):
    result, _ = finished
    assert result.ok, result.exit_codes
    assert set(result.exit_codes) == {"publisher", "sub-authorized"}


def test_every_message_accepted_across_rotations(finished):
    _, results = finished
    pub = _jsonl(results / "publisher.jsonl")
    published = {e["msg_id"] for e in pub if e["event"] == "published"}
    assert len(published) >= 240  # ~250 at 10 Hz x 25 s
    assert not [e for e in pub if e["event"] == "publish_skipped"]
    for i, ev in _members(results).items():
        accepted = {e["msg_id"] for e in ev if e["event"] == "accepted"}
        assert accepted == published, f"member {i}"
        assert not [e for e in ev if e["event"] == "rejected"], f"member {i}"


def test_at_least_two_rotations(finished):
    _, results = finished
    gk = _jsonl(results / "gk-server.jsonl")
    assert {e["epoch"] for e in gk if e["event"] == "rotation_started"} >= {0, 1, 2}
    assert len([e for e in gk if e["event"] == "rotation_completed"]) >= 2


def test_accepted_kids_span_epochs(finished):
    _, results = finished
    kids = {e["kid"] for e in _members(results)[0] if e["event"] == "accepted"}
    assert len(kids) >= 3
    assert all(k.startswith("gk:telemetry/s0:") for k in kids)


def test_wrap_costs_logged(finished):
    _, results = finished
    gk = _jsonl(results / "gk-server.jsonl")
    wraps = Counter(e["epoch"] for e in gk if e["event"] == "crypto_op" and e["op"] == "wrap")
    assert wraps and all(n == N + 1 for n in wraps.values())  # publisher + N subscribers
    assert [e for e in gk if e["event"] == "crypto_op" and e["op"] == "dek_gen"]


def test_ctrl_bytes_logged_both_ends(finished):
    _, results = finished
    assert [e for e in _jsonl(results / "gk-server.jsonl") if e["event"] == "ctrl_bytes"]
    assert [e for e in _jsonl(results / "publisher.jsonl") if e["event"] == "ctrl_bytes"]
    for ev in _members(results).values():
        assert [e for e in ev if e["event"] == "ctrl_bytes" and e["direction"] == "in"]
        assert [e for e in ev if e["event"] == "crypto_op" and e["op"] == "unwrap"]


def test_canary_never_logged(finished):
    _, results = finished
    assert [p.name for p in results.iterdir() if p.is_file() and b"CANARY-" in p.read_bytes()] == []
