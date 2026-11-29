import csv
import json
from dataclasses import dataclass, field

from controller.run_matrix import MatrixSpec, plan, run_matrix


def test_plan_counts_and_ids():
    runs = plan(MatrixSpec(experiments=["E0", "E1", "S"], reps=2, n_values=[5, 20], kas_ttl_values=[None]))
    by = {}
    for r in runs:
        by.setdefault(r.cfg_fields["experiment"], []).append(r)
    assert len(by["E0"]) == 4 * 2 * 2
    assert len(by["E1"]) == (1 + 1 + 2) * 2      # gk, abe, kas x {rotate false, true}
    assert len(by["S"]) == 4 * 2
    ids = [r.run_id for r in runs]
    assert len(set(ids)) == len(ids) and all(len(i) <= 64 for i in ids)
    assert {r.cfg_fields["seed"] for r in by["E0"]} == {1, 2}
    assert not [r for r in by["E1"] if r.cfg_fields["approach"] == "tls_only"]


def test_e1_runs_have_revoke_scenario():
    runs = plan(MatrixSpec(experiments=["E1"], reps=1, kas_ttl_values=[None, 15]))
    assert all(r.scenario == [{"t": 40.05, "event": "revoke", "subject": "sub-revoked"}] for r in runs)
    kas = [r for r in runs if r.cfg_fields["approach"] == "kas"]
    assert len(kas) == 4 and {r.cfg_fields.get("kas_cache_ttl_s") for r in kas} == {None, 15}


@dataclass
class FakeResult:
    ok: bool = True
    security: list | None = None
    exit_codes: dict = field(default_factory=dict)


class FakeRunner:
    def __init__(self, repo, fail=(), raise_on=(), bad_security=()):
        self.repo, self.calls = repo, []
        self.fail, self.raise_on, self.bad_security = set(fail), set(raise_on), set(bad_security)

    def __call__(self, cfg, scenario, startup_margin_s=10.0, repo_root=None):
        self.calls.append(cfg.run_id)
        d = self.repo / "results" / cfg.run_id
        d.mkdir(parents=True, exist_ok=True)
        from dataclasses import asdict
        (d / "metadata.json").write_text(json.dumps({"config": asdict(cfg), "scenario": scenario}))
        if cfg.run_id in self.raise_on:
            raise RuntimeError("docker exploded")
        sec = None
        if cfg.experiment == "S":
            sec = [{"test": "S1a_capture", "pass": "fail" if cfg.run_id in self.bad_security else "pass"}]
        return FakeResult(ok=cfg.run_id not in self.fail, security=sec)


def _status(repo):
    with (repo / "results" / "summary" / "m" / "matrix_status.csv").open(newline="") as fh:
        return {r["run_id"]: r for r in csv.DictReader(fh)}


SPEC = MatrixSpec(experiments=["E0", "S"], reps=1, approaches=["gk", "kas"], n_values=[2],
                  durations={"E0": 12, "S": 12}, warmup_s=2)


def test_resume_skips_finished_and_reruns_failed(tmp_path):
    ids = [r.run_id for r in plan(SPEC)]
    first = FakeRunner(tmp_path, fail={ids[1]})
    run_matrix(SPEC, tmp_path, runner=first, analyze=False)
    assert first.calls == ids and _status(tmp_path)[ids[1]]["status"] == "failed"
    second = FakeRunner(tmp_path)
    run_matrix(SPEC, tmp_path, runner=second, analyze=False)
    assert second.calls == [ids[1]]
    assert _status(tmp_path)[ids[1]]["status"] == "ok"
    third = FakeRunner(tmp_path)
    run_matrix(SPEC, tmp_path, runner=third, analyze=False, resume=False)
    assert third.calls == ids


def test_runner_exception_recorded_and_matrix_continues(tmp_path):
    ids = [r.run_id for r in plan(SPEC)]
    runner = FakeRunner(tmp_path, raise_on={ids[0]})
    rows = run_matrix(SPEC, tmp_path, runner=runner, analyze=False)
    assert runner.calls == ids
    st = _status(tmp_path)
    assert st[ids[0]]["status"] == "error" and "docker exploded" in st[ids[0]]["error"]
    assert [r["status"] for r in rows].count("ok") == len(ids) - 1


def test_s_run_with_failing_security_is_not_ok(tmp_path):
    s_id = next(r.run_id for r in plan(SPEC) if r.cfg_fields["experiment"] == "S")
    run_matrix(SPEC, tmp_path, runner=FakeRunner(tmp_path, bad_security={s_id}), analyze=False)
    assert _status(tmp_path)[s_id]["status"] == "security_failed"


def test_prefix_isolates_matrices(tmp_path):
    smoke = MatrixSpec(experiments=["E0"], reps=1, approaches=["gk"], n_values=[5], id_prefix="smoke")
    real = MatrixSpec(experiments=["E0"], reps=1, approaches=["gk"], n_values=[5])
    assert plan(smoke)[0].run_id.startswith("smoke-e0-") and plan(real)[0].run_id.startswith("m-e0-")
    run_matrix(smoke, tmp_path, runner=FakeRunner(tmp_path), analyze=False)
    runner = FakeRunner(tmp_path)
    run_matrix(real, tmp_path, runner=runner, analyze=False)
    assert runner.calls == [plan(real)[0].run_id]   # the smoke run never counts as done


def test_collect_filters_by_prefix(tmp_path):
    from analysis.analyze import collect
    from tests.unit.run_fixture import RunBuilder
    for name in ("m-e0-gk-n2-r01", "smoke-e0-gk-n2-r01", "e0-gk-20261129t000000"):
        b = RunBuilder(tmp_path, name)
        b.publish(1, 3.0, {0: 5, 1: 5})
        b.write()
    assert list(collect(tmp_path, prefix="m")["run_id"]) == ["m-e0-gk-n2-r01"]
    assert len(collect(tmp_path)) == 3


# ---------------------------------------------------------------------------
# P7 review: defaults that produce meaningful data; safe resume; Docker health
# ---------------------------------------------------------------------------
import pytest


def test_default_spec_covers_the_spec_sweeps():
    runs = plan(MatrixSpec(experiments=["E0", "E1", "S"], reps=1))
    e0 = [r for r in runs if r.cfg_fields["experiment"] == "E0"]
    assert {r.cfg_fields["n_subscribers"] for r in e0} == {5, 20, 50}
    kas = [r for r in runs if r.cfg_fields["experiment"] == "E1" and r.cfg_fields["approach"] == "kas"]
    assert {r.cfg_fields.get("kas_cache_ttl_s") for r in kas} == {15.0, 30.0}
    assert len(kas) == 4
    durations = {r.cfg_fields["experiment"]: r.cfg_fields["duration_s"] for r in runs}
    assert durations["E0"] >= 3 * 30 + 10   # >= 3 rotations after warm-up


def test_revocation_must_be_mid_epoch_and_inside_the_run():
    with pytest.raises(ValueError, match="mid-epoch"):
        plan(MatrixSpec(experiments=["E1"], reps=1, revoke_at_s=30.05))
    with pytest.raises(ValueError, match="epoch end"):
        plan(MatrixSpec(experiments=["E1"], reps=1, revoke_at_s=40.05, durations={"E1": 50}))
    (r,) = [x for x in plan(MatrixSpec(experiments=["E1"], reps=1, approaches=["gk"]))]
    t = r.scenario[0]["t"]
    assert 0.2 < (t % 30) / 30 < 0.8


def test_resume_reruns_when_recorded_config_differs(tmp_path):
    spec = MatrixSpec(experiments=["E0"], reps=1, approaches=["gk"], n_values=[2])
    run_matrix(spec, tmp_path, runner=FakeRunner(tmp_path), analyze=False)
    rid = plan(spec)[0].run_id
    again = FakeRunner(tmp_path)
    run_matrix(spec, tmp_path, runner=again, analyze=False)
    assert again.calls == []                              # same config: skipped
    changed = MatrixSpec(experiments=["E0"], reps=1, approaches=["gk"], n_values=[2], warmup_s=5)
    third = FakeRunner(tmp_path)
    run_matrix(changed, tmp_path, runner=third, analyze=False)
    assert third.calls == [rid]                           # different warm-up: re-run


def test_security_failed_is_final_not_retried(tmp_path):
    spec = MatrixSpec(experiments=["S"], reps=1, approaches=["gk"])
    rid = plan(spec)[0].run_id
    run_matrix(spec, tmp_path, runner=FakeRunner(tmp_path, bad_security={rid}), analyze=False)
    again = FakeRunner(tmp_path)
    run_matrix(spec, tmp_path, runner=again, analyze=False)
    assert again.calls == []


def test_docker_unavailable_aborts_instead_of_burning_runs(tmp_path):
    spec = MatrixSpec(experiments=["E0"], reps=2, approaches=["gk"], n_values=[2])
    runner = FakeRunner(tmp_path)
    rows = run_matrix(spec, tmp_path, runner=runner, analyze=False,
                      docker_ok=lambda: False, docker_wait_s=0.05)
    assert runner.calls == [] and rows and rows[-1]["status"] == "aborted"


def test_matrix_status_rows_without_metadata_reach_runs_csv(tmp_path):
    import pandas as pd

    from analysis.analyze import write_summary

    class NoMetaRunner(FakeRunner):
        def __call__(self, cfg, scenario, startup_margin_s=10.0, repo_root=None):
            raise RuntimeError("init-pki failed")

    spec = MatrixSpec(experiments=["E0"], reps=1, approaches=["gk"], n_values=[2])
    run_matrix(spec, tmp_path, runner=NoMetaRunner(tmp_path), analyze=False)
    out = tmp_path / "results" / "summary" / "m"
    write_summary(tmp_path / "results", out, prefix="m")
    runs = pd.read_csv(out / "runs.csv")
    assert list(runs["status"]) == ["error"]
