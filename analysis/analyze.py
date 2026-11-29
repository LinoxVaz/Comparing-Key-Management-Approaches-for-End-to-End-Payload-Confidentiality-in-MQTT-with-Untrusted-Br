"""Aggregate every run under results/ into results/summary/ (spec §10.3, §15).

    python analysis/analyze.py [--results results] [--out results/summary]

runs.csv              one metrics row per run (analysis/metrics.py), with status ok / failed /
                      incomplete and a reason; nothing is silently dropped.
e0_summary.csv        per configuration: mean, median, 95 % CI (t distribution) of every metric
e1_summary.csv        over the *ok* repetitions, plus n_runs_ok / n_runs_total.
security_summary.csv  per approach x S test: pass rate across repetitions.
plots/*.png           see analysis/plots.py.
Runs are grouped by their recorded configuration (metadata.json), never by run-id text.
"""
from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow `python analysis/analyze.py`
    sys.path.insert(0, str(ROOT))

from analysis.metrics import load_run, run_metrics  # noqa: E402

CONFIG_KEYS = ["experiment", "approach", "n_subscribers", "rate_hz", "rotation_period_s",
               "kas_cache_ttl_s", "kas_rotate_on_revoke", "payload_bytes", "duration_s",
               "warmup_s", "drain_s", "qos", "key_wait_timeout_s", "denial_backoff_s",
               "cpu_limits", "revoke_at_s"]
NON_METRICS = set(CONFIG_KEYS) | {"run_id", "seed", "status", "status_reason", "revoked_ts_ns",
                                  "security_fail_tests", "revoked_rejection_reason",
                                  "exposure_censored"}
SKIP_DIRS = {"summary", "bench", "_superseded"}
# two-sided 95 % t critical values, df = 1..30
_T975 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179,
         2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064,
         2.060, 2.056, 2.052, 2.048, 2.045, 2.042]


def ci95(values) -> tuple[float | None, float | None, float | None]:
    xs = [float(v) for v in values if v is not None and not (isinstance(v, float) and math.isnan(v))]
    if not xs:
        return None, None, None
    mean = sum(xs) / len(xs)
    if len(xs) < 2:
        return mean, None, None
    sd = math.sqrt(sum((x - mean) ** 2 for x in xs) / (len(xs) - 1))
    t = _T975[len(xs) - 2] if len(xs) - 1 <= len(_T975) else 1.96
    half = t * sd / math.sqrt(len(xs))
    return mean, mean - half, mean + half


def collect(results_root: Path, prefix: str | None = None) -> pd.DataFrame:
    rows = []
    for d in sorted(Path(results_root).iterdir()):
        if prefix is not None and not d.name.startswith(f"{prefix}-"):
            continue
        if d.is_dir() and d.name not in SKIP_DIRS and (d / "metadata.json").exists():
            rows.append(run_metrics(load_run(d)))
    return pd.DataFrame(rows)


def aggregate(df: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame()
    keys = [k for k in keys if k in df.columns]
    metrics = [c for c in df.columns if c not in NON_METRICS and pd.api.types.is_numeric_dtype(df[c])]
    out = []
    for group, g in df.groupby(keys, dropna=False):
        row = dict(zip(keys, group if isinstance(group, tuple) else (group,)))
        ok = g[g["status"] == "ok"]
        row["n_runs_total"], row["n_runs_ok"] = len(g), len(ok)
        for m in metrics:
            vals = ok[m].dropna().tolist()
            mean, lo, hi = ci95(vals)
            row[f"{m}_mean"] = mean
            row[f"{m}_median"] = float(pd.Series(vals).median()) if vals else None
            row[f"{m}_ci95_low"], row[f"{m}_ci95_high"] = lo, hi
        out.append(row)
    return pd.DataFrame(out)


def security_summary(results_root: Path, df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for _, run in df[df.get("experiment") == "S"].iterrows() if "experiment" in df else []:
        sec = Path(results_root) / run["run_id"] / "security.csv"
        if sec.exists():
            for r in pd.read_csv(sec).to_dict("records"):
                rows.append({"approach": run["approach"], "test": r["test"], "pass": r["pass"]})
    if not rows:
        return pd.DataFrame(columns=["approach", "test", "runs", "passed", "failed", "na", "pass_rate"])
    s = pd.DataFrame(rows)
    out = s.groupby(["approach", "test"])["pass"].agg(
        runs="count", passed=lambda x: (x == "pass").sum(), failed=lambda x: (x == "fail").sum(),
        na=lambda x: (x == "n/a").sum()).reset_index()
    judged = out["passed"] + out["failed"]
    out["pass_rate"] = (out["passed"] / judged).where(judged > 0)
    return out


def _with_unrecorded_runs(df: pd.DataFrame, out_dir: Path) -> pd.DataFrame:
    """Runs the matrix attempted but that never wrote metadata (e.g. init-pki failed) still
    appear, with their matrix status, so n_runs_total never hides them."""
    status_file = out_dir / "matrix_status.csv"
    if not status_file.exists():
        return df
    status = pd.read_csv(status_file).drop_duplicates("run_id", keep="last")
    known = set(df["run_id"]) if "run_id" in df else set()
    missing = status[~status["run_id"].isin(known)]
    if missing.empty:
        return df
    extra = pd.DataFrame({"run_id": missing["run_id"], "experiment": missing["experiment"],
                          "approach": missing["approach"], "status": missing["status"],
                          "status_reason": missing["error"].fillna("no metadata")})
    return pd.concat([df, extra], ignore_index=True)


def write_summary(results_root: Path, out_dir: Path, prefix: str | None = None) -> pd.DataFrame:
    from analysis import plots

    results_root, out_dir = Path(results_root), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    df = collect(results_root, prefix)
    df = _with_unrecorded_runs(df, out_dir)
    df.to_csv(out_dir / "runs.csv", index=False)
    for exp in ("E0", "E1"):
        part = df[df["experiment"] == exp] if not df.empty else df
        aggregate(part, CONFIG_KEYS).to_csv(out_dir / f"{exp.lower()}_summary.csv", index=False)
    security_summary(results_root, df).to_csv(out_dir / "security_summary.csv", index=False)
    bench = results_root / "bench" / "bench.csv"
    if bench.exists():
        pd.read_csv(bench).to_csv(out_dir / "bench_summary.csv", index=False)
    plots.make_all(df, out_dir / "plots")
    return df


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Aggregate results into results/summary")
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--prefix", help="only runs whose id starts with <prefix>- (e.g. m)")
    args = ap.parse_args(argv)
    out = args.out or (args.results / "summary" / (args.prefix or "all"))
    df = write_summary(args.results, out, prefix=args.prefix)
    counts = df["status"].value_counts().to_dict() if not df.empty else {}
    sys.stdout.write(f"{len(df)} runs analysed: {counts}\n")


if __name__ == "__main__":
    main()
