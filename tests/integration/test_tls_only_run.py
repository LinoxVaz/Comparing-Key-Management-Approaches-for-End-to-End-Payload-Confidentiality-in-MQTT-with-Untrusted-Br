"""M1: the controller runs one full tls_only run end to end (spec §12 M1)."""
from __future__ import annotations

import json

import pytest

from controller.run_experiment import REPO_ROOT, run
from tests.integration.conftest import new_config

pytestmark = pytest.mark.integration

N = 2


def _jsonl(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


@pytest.fixture(scope="module")
def finished_run(app_image):
    cfg = new_config("e2e", duration_s=15, warmup_s=2, rate_hz=10, n_subscribers=N, drain_s=3)
    result = run(cfg, [], startup_margin_s=8)
    return result, REPO_ROOT / "results" / cfg.run_id


def test_run_succeeds(finished_run):
    result, _ = finished_run
    assert result.ok, result.exit_codes
    assert set(result.exit_codes) == {"publisher", "sub-authorized"}


def test_every_published_message_accepted_by_every_member(finished_run):
    _, results = finished_run
    pub = _jsonl(results / "publisher.jsonl")
    published = {e["msg_id"] for e in pub if e["event"] == "published"}
    assert len(published) >= 140  # ~150 at 10 Hz x 15 s
    for i in range(N):
        sub = _jsonl(results / f"sub-authorized-sub-authorized-{i}.jsonl")
        accepted = {e["msg_id"] for e in sub if e["event"] == "accepted"}
        assert accepted == published
        assert not [e for e in sub if e["event"] == "rejected"]


def test_event_records_have_required_fields(finished_run):
    _, results = finished_run
    for path in results.glob("*.jsonl"):
        if path.name == "resources.jsonl":
            continue
        for e in _jsonl(path):
            assert {"ts_ns", "run_id", "container", "role", "event"} <= set(e)


def test_latency_is_positive_and_sane(finished_run):
    _, results = finished_run
    pub = {e["msg_id"]: e["ts_ns"] for e in _jsonl(results / "publisher.jsonl")
           if e["event"] == "published"}
    sub = _jsonl(results / "sub-authorized-sub-authorized-0.jsonl")
    lat = [e["ts_ns"] - pub[e["msg_id"]] for e in sub if e["event"] == "accepted"]
    assert lat and min(lat) > 0 and max(lat) < 2e9


def test_canary_never_logged(finished_run):
    _, results = finished_run
    assert [p.name for p in results.iterdir() if p.is_file() and b"CANARY-" in p.read_bytes()] == []


def test_resources_sampled(finished_run):
    _, results = finished_run
    rows = _jsonl(results / "resources.jsonl")
    assert {"mosquitto", "publisher", "sub-authorized"} <= {r["container"] for r in rows}
    assert all(r["cpu_pct"] >= 0 and r["mem_bytes"] > 0 for r in rows)


def test_metadata_written(finished_run):
    _, results = finished_run
    meta = json.loads((results / "metadata.json").read_text(encoding="utf-8"))
    assert {"host", "docker", "images", "t0_ns", "config"} <= set(meta)
    assert meta["docker"]["ncpu"] and meta["docker"]["mem_total"]
