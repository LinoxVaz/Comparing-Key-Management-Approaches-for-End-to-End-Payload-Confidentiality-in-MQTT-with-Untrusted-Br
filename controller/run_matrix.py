"""Run the experiment matrix unattended, then analyse it (spec §12 M7, §15).

    python controller/run_matrix.py --experiments E0 E1 S --reps 10 --dry-run   # plan + time
    python controller/run_matrix.py --experiments E0 E1 S --reps 10             # run it

Defaults reproduce the spec's sweeps and give every metric enough events:
- E0: every approach x N in {5, 20, 50}; 120 s, so 3 rotations (period 30 s) after warm-up.
- E1: gk, abe, and kas x {rotate_on_revoke false, true} x TTL in {period/2, period}; 90 s,
  revoking sub-revoked at 40.05 s: mid-epoch (after it fetched the current key, between
  publish ticks), with the epoch end (60 s) well inside the run, so the KAS cached-key
  exposure is cut by TTL / epoch end, never by the run end. Validated in `plan`.
- S: every approach, 60 s.
- The crypto microbenchmark runs first (`--no-bench` to skip).
Repetition r uses seed r (r = 1..reps). Run ids are deterministic and prefixed (`m-e0-gk-n5-r03`); a matrix
resumes and summarises only its own prefix. On resume a run is skipped only if it finished
(`ok`, or `security_failed`, which is a result, not an infrastructure failure) AND its
recorded configuration equals the planned one. A failing run is recorded and the matrix
continues; if Docker is unreachable the matrix waits, then stops instead of burning runs.
Inputs are identical for every approach inside an experiment (fairness rule 2).
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from common.config import config_from_dict  # noqa: E402

STATUS_FIELDS = ("run_id", "experiment", "approach", "status", "seconds", "error")
APPROACHES = ["tls_only", "gk", "kas", "abe"]
FINAL_STATUSES = {"ok", "security_failed"}
RUN_OVERHEAD_S = 25  # init-pki, compose up/stop/down, evaluation
# fields whose recorded value must match the plan for a finished run to be reused
RESUME_KEYS = ("experiment", "approach", "seed", "n_subscribers", "duration_s", "warmup_s",
               "drain_s", "rotation_period_s", "rate_hz", "kas_rotate_on_revoke",
               "kas_cache_ttl_s", "cpu_limits")


@dataclass
class MatrixSpec:
    experiments: list[str]
    reps: int
    approaches: list[str] = field(default_factory=lambda: list(APPROACHES))
    n_values: list[int] = field(default_factory=lambda: [5, 20, 50])  # E0 sweep (spec §5.3)
    n_default: int = 5                                                # E1 and S pool size
    durations: dict[str, float] = field(default_factory=lambda: {"E0": 120.0, "E1": 90.0, "S": 60.0})
    warmup_s: float = 10.0
    drain_s: float = 5.0
    rotation_period_s: float = 30.0
    rate_hz: float = 10.0
    kas_ttl_values: list[float | None] | None = None  # None -> [period / 2, period]
    revoke_at_s: float = 40.05
    # t0 = now + margin, fixed before `compose up`. The pilot saw the last container start up to
    # t0 + 22.5 s with 12 s (Docker Desktop on Windows), so 30 s; the analysis still gates on
    # every member holding the first key (ready_delay_s / lost_before_ready).
    startup_margin_s: float = 30.0
    cpu_limits: dict[str, float] = field(default_factory=dict)
    id_prefix: str = "m"

    def ttl_values(self) -> list[float | None]:
        if self.kas_ttl_values is not None:
            return list(self.kas_ttl_values)
        return [self.rotation_period_s / 2, self.rotation_period_s]


@dataclass
class PlannedRun:
    run_id: str
    cfg_fields: dict
    scenario: list[dict]


def _ttl_tag(ttl) -> str:
    return "def" if ttl is None else f"{ttl:g}".replace(".", "p")


def _validate_revocation(spec: MatrixSpec) -> None:
    period, t = spec.rotation_period_s, spec.revoke_at_s
    phase = (t % period) / period
    if not 0.2 < phase < 0.8:
        raise ValueError(f"revoke_at_s={t} is not mid-epoch (phase {phase:.2f} of a {period} s "
                         "epoch): right after a rotation the revoked KAS subscriber has not yet "
                         "fetched the new key, which hides the cached-key effect")
    epoch_end = (t // period + 1) * period
    duration = spec.durations.get("E1", 0)
    if t <= spec.warmup_s or epoch_end > duration - 5:
        raise ValueError(f"revoke_at_s={t}: the revocation must follow warm-up and its epoch end "
                         f"({epoch_end} s) must lie inside the E1 run ({duration} s) with margin, "
                         "so the run end never cuts the exposure")


def plan(spec: MatrixSpec) -> list[PlannedRun]:
    if "E1" in spec.experiments:
        _validate_revocation(spec)
    p = spec.id_prefix

    def base(exp):
        return {"duration_s": spec.durations[exp], "warmup_s": spec.warmup_s,
                "drain_s": spec.drain_s, "rotation_period_s": spec.rotation_period_s,
                "rate_hz": spec.rate_hz, "cpu_limits": dict(spec.cpu_limits), "experiment": exp}

    out = []
    for rep in range(1, spec.reps + 1):
        seed = rep
        if "E0" in spec.experiments:
            for approach in spec.approaches:
                for n in spec.n_values:
                    out.append(PlannedRun(f"{p}-e0-{approach}-n{n}-r{rep:02d}",
                                          {**base("E0"), "approach": approach, "n_subscribers": n,
                                           "seed": seed}, []))
        if "E1" in spec.experiments:
            scenario = [{"t": spec.revoke_at_s, "event": "revoke", "subject": "sub-revoked"}]
            for approach in [a for a in spec.approaches if a != "tls_only"]:
                variants = ([(rot, ttl) for rot in (False, True) for ttl in spec.ttl_values()]
                            if approach == "kas" else [(False, None)])
                for rot, ttl in variants:
                    tag = f"-rot{int(rot)}-ttl{_ttl_tag(ttl)}" if approach == "kas" else ""
                    fields = {**base("E1"), "approach": approach, "n_subscribers": spec.n_default,
                              "seed": seed, "kas_rotate_on_revoke": rot}
                    if ttl is not None:
                        fields["kas_cache_ttl_s"] = ttl
                    out.append(PlannedRun(f"{p}-e1-{approach}{tag}-r{rep:02d}", fields, scenario))
        if "S" in spec.experiments:
            for approach in spec.approaches:
                out.append(PlannedRun(f"{p}-s-{approach}-r{rep:02d}",
                                      {**base("S"), "approach": approach,
                                       "n_subscribers": spec.n_default, "seed": seed}, []))
    return out


def estimated_seconds(spec: MatrixSpec, runs: list[PlannedRun]) -> float:
    return sum(spec.startup_margin_s + r.cfg_fields["duration_s"] + spec.drain_s + RUN_OVERHEAD_S
               for r in runs)


def summary_dir(repo_root: Path, prefix: str) -> Path:
    return Path(repo_root) / "results" / "summary" / prefix


def _status_path(repo_root: Path, prefix: str) -> Path:
    return summary_dir(repo_root, prefix) / "matrix_status.csv"


def read_status(repo_root: Path, prefix: str) -> dict[str, dict]:
    path = _status_path(repo_root, prefix)
    if not path.exists():
        return {}
    with path.open(newline="", encoding="utf-8") as fh:
        return {r["run_id"]: r for r in csv.DictReader(fh)}  # last row per run wins


def _append_status(repo_root: Path, prefix: str, row: dict) -> None:
    path = _status_path(repo_root, prefix)
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=STATUS_FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)


def _same_config(planned: PlannedRun, cfg, meta_path: Path) -> bool:
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    recorded, wanted = meta.get("config", {}), asdict(cfg)
    return (all(recorded.get(k) == wanted.get(k) for k in RESUME_KEYS)
            and (meta.get("scenario") or []) == planned.scenario)


def docker_available() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _default_runner(cfg, scenario, startup_margin_s, repo_root):
    from controller.run_experiment import run
    return run(cfg, scenario, repo_root=repo_root, startup_margin_s=startup_margin_s)


def run_matrix(spec: MatrixSpec, repo_root: Path = REPO_ROOT, runner=None, resume: bool = True,
               analyze: bool = True, log=sys.stdout.write, docker_ok=None,
               docker_wait_s: float = 600.0) -> list[dict]:
    runner = runner or _default_runner
    docker_ok = docker_ok or (docker_available if runner is _default_runner else (lambda: True))
    done = read_status(repo_root, spec.id_prefix) if resume else {}
    runs = plan(spec)
    rows = []
    for i, planned in enumerate(runs, start=1):
        cfg = config_from_dict({"run_id": planned.run_id, **planned.cfg_fields})
        meta = Path(repo_root) / "results" / planned.run_id / "metadata.json"
        if (resume and done.get(planned.run_id, {}).get("status") in FINAL_STATUSES
                and _same_config(planned, cfg, meta)):
            log(f"[{i}/{len(runs)}] {planned.run_id}: already done, skipped\n")
            continue
        deadline = time.monotonic() + docker_wait_s
        while not docker_ok():
            if time.monotonic() > deadline:
                row = {"run_id": planned.run_id, "experiment": cfg.experiment, "approach": cfg.approach,
                       "status": "aborted", "seconds": 0, "error": "Docker unavailable; matrix stopped"}
                _append_status(repo_root, spec.id_prefix, row)
                rows.append(row)
                log(f"Docker unavailable for {docker_wait_s:.0f} s: matrix stopped; re-run to resume\n")
                return rows
            time.sleep(min(10.0, max(0.01, docker_wait_s / 10)))
        started = time.monotonic()
        error = ""
        try:
            result = runner(cfg, planned.scenario, startup_margin_s=spec.startup_margin_s,
                            repo_root=repo_root)
            if not result.ok:
                status = "failed"
            elif cfg.experiment == "S" and (result.security is None
                                            or any(r["pass"] == "fail" for r in result.security)):
                status = "security_failed"
            else:
                status = "ok"
        except Exception as exc:  # one broken run never stops the matrix
            status, error = "error", f"{type(exc).__name__}: {exc}"[:300]
        row = {"run_id": planned.run_id, "experiment": cfg.experiment, "approach": cfg.approach,
               "status": status, "seconds": round(time.monotonic() - started, 1), "error": error}
        _append_status(repo_root, spec.id_prefix, row)
        rows.append(row)
        log(f"[{i}/{len(runs)}] {planned.run_id}: {status} ({row['seconds']} s)\n")
    if analyze:
        from analysis.analyze import write_summary
        write_summary(Path(repo_root) / "results", summary_dir(repo_root, spec.id_prefix),
                      prefix=spec.id_prefix)
    return rows


def run_bench(repo_root: Path, iterations: int, n_values: list[int]) -> None:
    out = (Path(repo_root) / "results" / "bench").resolve()
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--cpus", "1", "-v", f"{out}:/results/bench",
                    "--entrypoint", "python", "ztt-app:latest", "-m", "bench.crypto_bench",
                    "--out", "/results/bench/bench.csv", "--iterations", str(iterations),
                    "--n", *map(str, n_values)], check=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the E0/E1/S experiment matrix")
    ap.add_argument("--experiments", nargs="+", default=["E0", "E1", "S"], choices=["E0", "E1", "S"])
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--approaches", nargs="+", default=APPROACHES, choices=APPROACHES)
    ap.add_argument("--n", type=int, nargs="+", default=[5, 20, 50], help="E0 subscriber pool sizes")
    ap.add_argument("--duration", type=float, help="override every experiment's duration (s)")
    ap.add_argument("--warmup", type=float, default=10.0)
    ap.add_argument("--rotation-period", type=float, default=30.0)
    ap.add_argument("--rate", type=float, default=10.0)
    ap.add_argument("--kas-ttl", type=float, nargs="+", help="E1 KAS TTLs (default: period/2, period)")
    ap.add_argument("--revoke-at", type=float, default=40.05)
    ap.add_argument("--startup-margin", type=float, default=30.0,
                    help="head start given to the containers before t0 (s)")
    ap.add_argument("--prefix", default="m", help="run-id prefix; results/summary/<prefix>/")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--no-bench", action="store_true", help="skip the crypto microbenchmark")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    durations = {"E0": 120.0, "E1": 90.0, "S": 60.0}
    if args.duration:
        durations = {k: args.duration for k in durations}
    spec = MatrixSpec(experiments=args.experiments, reps=args.reps, approaches=args.approaches,
                      n_values=args.n, durations=durations, warmup_s=args.warmup,
                      rotation_period_s=args.rotation_period, rate_hz=args.rate,
                      kas_ttl_values=args.kas_ttl, revoke_at_s=args.revoke_at, id_prefix=args.prefix,
                      startup_margin_s=args.startup_margin)
    runs = plan(spec)
    hours = estimated_seconds(spec, runs) / 3600
    sys.stdout.write(f"{len(runs)} runs planned, about {hours:.1f} h\n")
    if args.dry_run:
        for r in runs:
            sys.stdout.write(f"  {r.run_id}\n")
        return 0
    if not args.no_bench:
        run_bench(REPO_ROOT, iterations=200, n_values=sorted(set(args.n)))
    rows = run_matrix(spec, resume=not args.no_resume)
    bad = [r for r in rows if r["status"] != "ok"]
    sys.stdout.write(f"done: {len(rows) - len(bad)} ok, {len(bad)} not ok\n")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
