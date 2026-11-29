import math

import pandas as pd
import pytest

from analysis.analyze import CONFIG_KEYS, aggregate, ci95, collect, write_summary
from tests.unit.run_fixture import RunBuilder


def _e0(root, name, seed, n=2, lat=5.0):
    b = RunBuilder(root, name, approach="gk", n=n, seed=seed)
    b.ev("publisher", "key_update", 8.0, kid="gk:telemetry/s0:1:0", epoch=1)
    for i in range(n):
        b.ev(b.member(i), "key_update", 8.002, kid="gk:telemetry/s0:1:0", epoch=1)
    for seq, at in enumerate((3.0, 4.0, 8.5)):
        b.publish(seq, at, {i: lat for i in range(n)})
    b.resource("sub-authorized", 3.0, 10.0, 2**20)
    return b.write()


def test_ci95_matches_t_table():
    mean, lo, hi = ci95([1.0, 2.0, 3.0])
    assert mean == 2.0
    assert hi - mean == pytest.approx(4.303 * 1.0 / math.sqrt(3), rel=1e-3)
    assert ci95([5.0]) == (5.0, None, None)


def test_aggregate_groups_by_config_not_name(tmp_path):
    for r, lat in enumerate((4.0, 5.0, 6.0)):
        _e0(tmp_path, f"whatever-{r}", seed=r + 1, lat=lat)
    _e0(tmp_path, "other", seed=1, n=3)
    df = collect(tmp_path)
    agg = aggregate(df[df.experiment == "E0"], CONFIG_KEYS)
    assert len(agg) == 2
    g = agg[agg.n_subscribers == 2].iloc[0]
    assert g["n_runs_ok"] == 3 and g["lat_median_ms_mean"] == pytest.approx(5.0)


def test_failed_and_incomplete_counted(tmp_path):
    _e0(tmp_path, "ok-1", seed=1)
    d = _e0(tmp_path, "broken", seed=2)
    (d / "publisher.jsonl").unlink()
    df = collect(tmp_path)
    agg = aggregate(df, CONFIG_KEYS)
    row = agg.iloc[0]
    assert row["n_runs_total"] == 2 and row["n_runs_ok"] == 1


def test_write_summary_files(tmp_path):
    for r in range(2):
        _e0(tmp_path, f"e0-{r}", seed=r + 1)
    b = RunBuilder(tmp_path, "e1-0", approach="kas", experiment="E1")
    b.publish(1, 3.0, {0: 5, 1: 5}, kid="kas:telemetry/s0:0:0")
    b.ev("registry", "revoked", 10.0, subject="sub-revoked")
    b.write()
    s = RunBuilder(tmp_path, "s-0", approach="kas", experiment="S")
    s.publish(1, 3.0, {0: 5, 1: 5})
    s.security([("S1a_capture", "pass"), ("S2_unauthorized", "pass")]).write()
    out = tmp_path / "summary"
    write_summary(tmp_path, out)
    for name in ("runs.csv", "e0_summary.csv", "e1_summary.csv", "security_summary.csv"):
        assert (out / name).exists(), name
    assert list((out / "plots").glob("*.png"))
    sec = pd.read_csv(out / "security_summary.csv")
    assert set(sec["test"]) == {"S1a_capture", "S2_unauthorized"} and (sec["pass_rate"] == 1.0).all()
    assert "summary" not in set(pd.read_csv(out / "runs.csv")["run_id"])
