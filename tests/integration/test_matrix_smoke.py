"""M7: a tiny real matrix runs unattended and produces the summary (spec §15, scaled down)."""
from __future__ import annotations

import csv

import pandas as pd
import pytest

from controller.run_matrix import MatrixSpec, plan, run_matrix, summary_dir
from controller.run_experiment import REPO_ROOT

pytestmark = pytest.mark.integration

SPEC = MatrixSpec(experiments=["E0", "E1", "S"], reps=1, approaches=["gk"], n_values=[2],
                  n_default=2, durations={"E0": 15, "E1": 20, "S": 15}, warmup_s=2,
                  rotation_period_s=6, revoke_at_s=8.05, id_prefix="smoke")


@pytest.fixture(scope="module")
def matrix(app_image):
    rows = run_matrix(SPEC, REPO_ROOT, resume=False, log=lambda s: None)
    return rows, summary_dir(REPO_ROOT, "smoke")


def test_every_run_ok(matrix):
    rows, _ = matrix
    assert [r["run_id"] for r in rows] == [p.run_id for p in plan(SPEC)]
    assert {r["status"] for r in rows} == {"ok"}, rows


def test_summary_files(matrix):
    _, out = matrix
    for name in ("runs.csv", "e0_summary.csv", "e1_summary.csv", "security_summary.csv",
                 "matrix_status.csv"):
        assert (out / name).exists(), name
    assert list((out / "plots").glob("*.png"))
    runs = pd.read_csv(out / "runs.csv")
    assert set(runs["run_id"]) == {p.run_id for p in plan(SPEC)}   # only this matrix's runs
    assert (runs["status"] == "ok").all()


def test_metrics_populated(matrix):
    _, out = matrix
    runs = pd.read_csv(out / "runs.csv").set_index("experiment")
    assert runs.loc["E0", "lat_median_ms"] > 0 and runs.loc["E0", "rotations"] >= 1
    assert runs.loc["E1", "exposure_s"] < 1.5 and runs.loc["E1", "revocation_complete_ms"] > 0
    with (out / "security_summary.csv").open(newline="") as fh:
        assert all(float(r["pass_rate"]) == 1.0 for r in csv.DictReader(fh) if r["pass_rate"])
