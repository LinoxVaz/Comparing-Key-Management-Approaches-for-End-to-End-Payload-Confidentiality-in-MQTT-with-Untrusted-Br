"""M5: E1 — subscriber revocation for every approach (spec §12 M5, §10.3 E1 metrics)."""
from __future__ import annotations

import json

import pytest

from controller.run_experiment import REPO_ROOT, run
from tests.integration.conftest import new_config

pytestmark = pytest.mark.integration

N = 2
REVOKE_AT_S = 13.05  # between two 10 Hz publish ticks (no ties)
PERIOD_S = 10
SCENARIO = [{"t": REVOKE_AT_S, "event": "revoke", "subject": "sub-revoked"}]
CASES = [("gk", False), ("kas", False), ("kas", True), ("abe", False)]
EXPECTED_REJECTION = {"gk": "key_unavailable", "kas": "key_denied", "abe": "key_denied"}
KEY_SERVICE_LOG = {"gk": "gk-server.jsonl", "kas": "kas.jsonl", "abe": "abe-authority.jsonl"}


def _jsonl(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


@pytest.fixture(scope="module", params=CASES, ids=[f"{a}-rotate{r}" for a, r in CASES])
def e1(request, app_image):
    approach, rotate = request.param
    cfg = new_config(f"{approach}{int(rotate)}", approach=approach, experiment="E1",
                     duration_s=30, warmup_s=2, rotation_period_s=PERIOD_S, n_subscribers=N,
                     drain_s=3, key_wait_timeout_s=3, kas_rotate_on_revoke=rotate)
    result = run(cfg, SCENARIO, startup_margin_s=12)
    results = REPO_ROOT / "results" / cfg.run_id
    registry = _jsonl(results / "registry.jsonl")
    (revoked,) = [e for e in registry if e["event"] == "revoked"]
    published = {e["msg_id"]: e["ts_ns"] for e in _jsonl(results / "publisher.jsonl")
                 if e["event"] == "published"}
    return {"approach": approach, "rotate": rotate, "result": result, "results": results,
            "revoked_ns": revoked["ts_ns"], "published": published,
            "revoked_log": _jsonl(results / "sub-revoked-sub-revoked.jsonl")}


def test_e1_run_succeeds(e1):
    assert e1["result"].ok, e1["result"].exit_codes
    assert {"publisher", "sub-authorized", "sub-revoked"} <= set(e1["result"].exit_codes)


def test_revocation_logged_and_notified(e1):
    key_log = _jsonl(e1["results"] / KEY_SERVICE_LOG[e1["approach"]])
    notified = [e for e in key_log if e["event"] == "revocation_notified" and not e.get("duplicate")]
    assert [e["subject"] for e in notified] == ["sub-revoked"]
    assert notified[0]["ts_ns"] >= e1["revoked_ns"]


def test_authorized_members_unaffected(e1):
    for i in range(N):
        ev = _jsonl(e1["results"] / f"sub-authorized-sub-authorized-{i}.jsonl")
        assert {e["msg_id"] for e in ev if e["event"] == "accepted"} == set(e1["published"]), i
        assert not [e for e in ev if e["event"] == "rejected"], i


def _exposure_s(e1):
    accepted = [e1["published"][e["msg_id"]] for e in e1["revoked_log"] if e["event"] == "accepted"]
    return (max(accepted) - e1["revoked_ns"]) / 1e9


def test_revoked_exposure_bounded(e1):
    exposure = _exposure_s(e1)
    if e1["approach"] == "kas" and not e1["rotate"]:
        # cached-key effect: the revoked subscriber keeps decrypting until TTL / epoch end
        assert 1.5 < exposure <= PERIOD_S + 1, exposure
    else:
        assert exposure < 1.5, exposure


def test_revoked_rejections_after_revocation(e1):
    after = [e for e in e1["revoked_log"] if e["event"] == "rejected" and e["ts_ns"] > e1["revoked_ns"]]
    assert after
    assert {e["reason"] for e in after} == {EXPECTED_REJECTION[e1["approach"]]}
    accepted_after_end = [e for e in e1["revoked_log"] if e["event"] == "accepted"
                          and e1["published"][e["msg_id"]] > e1["revoked_ns"] + (PERIOD_S + 1) * 1e9]
    assert not accepted_after_end


def test_revocation_cost_logged(e1):
    key_log = _jsonl(e1["results"] / KEY_SERVICE_LOG[e1["approach"]])
    if e1["approach"] == "gk":
        (rot,) = [e for e in key_log if e["event"] == "rotation_started" and e["reason"] == "revocation"]
        done = [e for e in key_log if e["event"] == "rotation_completed" and e["epoch"] == rot["epoch"]]
        assert done and done[0]["n"] == N + 1  # pool + publisher; revoked member excluded
    elif e1["approach"] == "abe":
        (issued,) = [e for e in key_log if e["event"] == "userkeys_issued" and e["reason"] == "revocation"]
        assert issued["n"] == N
    elif e1["rotate"]:
        assert [e for e in key_log if e["event"] == "epoch_created" and e["reason"] == "revocation"]
    else:
        assert not [e for e in key_log if e["event"] == "epoch_created" and e["reason"] == "revocation"]
