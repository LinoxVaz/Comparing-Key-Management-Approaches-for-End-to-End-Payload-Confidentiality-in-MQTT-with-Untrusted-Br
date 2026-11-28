"""M3: kas works end to end, with on-demand requests, per-request authorization and the cache."""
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
    cfg = new_config("kas", approach="kas", duration_s=25, warmup_s=2, rotation_period_s=8,
                     n_subscribers=N, drain_s=3)
    result = run(cfg, [], startup_margin_s=10)
    return result, REPO_ROOT / "results" / cfg.run_id


def _members(results):
    return {i: _jsonl(results / f"sub-authorized-sub-authorized-{i}.jsonl") for i in range(N)}


def test_kas_run_succeeds(finished):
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


def test_on_demand_requests(finished):
    _, results = finished
    kas = _jsonl(results / "kas.jsonl")
    granted = [e for e in kas if e["event"] == "kas_request" and e["decision"] == "granted"]
    used = set()
    for i, ev in _members(results).items():
        kids = {e["kid"] for e in ev if e["event"] == "accepted"}
        requested = {e["kid"] for e in ev if e["event"] == "key_requested"}
        assert kids <= requested, f"member {i}"
        assert {e["kid"] for e in ev if e["event"] == "key_received"} >= kids
        used |= kids
    assert len(used) >= 3
    assert len(granted) >= len(used) * (N + 1)


def test_new_kid_messages_wait_for_key(finished):
    _, results = finished
    for i, ev in _members(results).items():
        accepted_kids = {e["kid"] for e in ev if e["event"] == "accepted"}
        waited = [e for e in ev if e["event"] == "buffered" and e["outcome"] == "released"]
        assert {e["kid"] for e in waited} >= accepted_kids, f"member {i}"
        assert all(e["wait_ns"] > 0 for e in waited)


def test_authorization_checked_per_request(finished):
    _, results = finished
    kas = _jsonl(results / "kas.jsonl")
    decided = [e for e in kas if e["event"] == "kas_request"
               and e["decision"] in ("granted", "denied", "authz_error")]
    registry_calls = [e for e in _jsonl(results / "registry.jsonl")
                      if e["event"] == "ctrl_bytes" and e["path"] == "/authorized"]
    # one registry call per key request, plus one per publisher stream admission
    assert len(decided) <= len(registry_calls) <= len(decided) + 3


def test_wrap_on_request_logged(finished):
    _, results = finished
    kas = _jsonl(results / "kas.jsonl")
    granted = [e for e in kas if e["event"] == "kas_request" and e["decision"] == "granted"]
    wraps = [e for e in kas if e["event"] == "crypto_op" and e["op"] == "wrap"]
    assert len(wraps) == len(granted)


def test_canary_never_logged(finished):
    _, results = finished
    assert [p.name for p in results.iterdir() if p.is_file() and b"CANARY-" in p.read_bytes()] == []
