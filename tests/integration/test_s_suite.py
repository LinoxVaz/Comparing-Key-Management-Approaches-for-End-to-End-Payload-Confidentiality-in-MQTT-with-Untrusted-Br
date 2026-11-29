"""M6: the S-suite passes for every protected approach, and S1 detects the canary for tls_only."""
from __future__ import annotations

import csv
import json
import subprocess

import pytest

from controller.run_experiment import REPO_ROOT, run
from tests.integration.conftest import new_config

pytestmark = pytest.mark.integration

APPROACHES = ["tls_only", "gk", "kas", "abe"]
# Same names as clients.rogue_mutations (not imported: the host test env has no cbor2/charm).
MUTATIONS = ["ct_bitflip", "sig_bitflip", "seq_modified", "kid_modified", "resigned_rogue",
             "forged_as_publisher", "moved_topic", "replay"]
ABE_EXTRA = "key_msg_as_telemetry"


@pytest.fixture(scope="module", params=APPROACHES)
def s(request, app_image):
    approach = request.param
    cfg = new_config(approach, approach=approach, experiment="S", duration_s=20, warmup_s=2,
                     rotation_period_s=8, n_subscribers=2, drain_s=3, key_wait_timeout_s=3)
    result = run(cfg, [], startup_margin_s=12)
    results = REPO_ROOT / "results" / cfg.run_id
    with (results / "security.csv").open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    return {"approach": approach, "result": result, "results": results, "rows": rows, "cfg": cfg}


def test_s_run_succeeds(s):
    assert s["result"].ok, s["result"].exit_codes
    assert {"publisher", "sub-authorized", "rogue", "sub-unauthorized"} <= set(s["result"].exit_codes)


def test_security_csv_all_pass(s):
    failing = [r for r in s["rows"] if r["pass"] == "fail"]
    assert not failing, failing
    by = {r["test"]: r for r in s["rows"]}
    canary = {t: int(by[t]["observed"].split()[0].split("=")[1]) for t in ("S1a_capture", "S1b_mosquitto_db")}
    if s["approach"] == "tls_only":  # positive control: the broker sees plaintext
        assert canary["S1a_capture"] > 0 and canary["S1b_mosquitto_db"] > 0
    else:
        assert canary == {"S1a_capture": 0, "S1b_mosquitto_db": 0}


def test_s3_covers_every_mutation(s):
    tests = {r["test"] for r in s["rows"]}
    if s["approach"] == "tls_only":
        assert not {f"S3_{m}" for m in MUTATIONS} & tests
        return
    expected = {f"S3_{m}" for m in MUTATIONS}
    if s["approach"] == "abe":
        expected.add(f"S3_{ABE_EXTRA}")
    assert expected <= tests


def test_rogue_is_data_net_only(s):
    out = subprocess.run(["docker", "compose", "-p", "ztt", "-f", str(REPO_ROOT / "docker-compose.yml"),
                          "config", "--format", "json"], capture_output=True, text=True,
                         env={**__import__("os").environ, "RUN_ID": s["cfg"].run_id, "COMPOSE_PROFILES": "s"})
    networks = json.loads(out.stdout)["services"]["rogue"]["networks"]
    assert set(networks) == {"data-net"}


def test_canary_never_logged(s):
    hits = [p.name for p in s["results"].iterdir() if p.is_file() and b"CANARY-" in p.read_bytes()]
    assert hits == []
