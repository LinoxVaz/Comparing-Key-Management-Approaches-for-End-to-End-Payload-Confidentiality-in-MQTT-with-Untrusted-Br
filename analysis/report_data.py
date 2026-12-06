"""Report-ready data from the collected data sets (results_<host>_version/).

    python analysis/report_data.py [--hosts Luis Pedro] [--out report_data]

Reads only what is in git: each data set's summary/m/runs.csv (one metrics row per run, from
analysis/metrics.py), its bench/bench.csv, each run's metadata.json and, for S runs,
security.csv. Raw JSONL logs are not needed.

Outputs (see report_data/README.md):
  long/*.csv     tidy: one row per host x configuration x metric (mean, 95 % CI, runs), for plots
  tables/<host>/ wide, formatted "mean [ci_low, ci_high]", one file per report table
  data_quality.csv, cross_host.csv, e1_runs.csv
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analysis.analyze import ci95  # noqa: E402  (same CI as the stored summaries)

LABEL = {"tls_only": "TLS-only", "gk": "GK", "kas": "KAS", "abe": "CP-ABE"}
ORDER = ["tls_only", "gk", "kas", "abe"]
E1_ORDER = ["GK", "KAS rotate TTL15", "KAS rotate TTL30", "CP-ABE", "KAS cached TTL15",
            "KAS cached TTL30"]
E0A_METRICS = ["lat_median_ms", "lat_p95_ms", "lost", "msgs_measured"]
E0B_METRICS = ["lat_post_rot_median_ms", "lat_post_rot_p95_ms", "msgs_post_rot",
               "distribution_lag_ms", "rotations_not_fully_distributed",
               "ctrl_bytes_per_rotation", "ctrl_msgs_per_rotation", "keygen_cost_ms",
               "dek_gen_ms", "wrap_per_rotation_ms", "kas_request_ms", "encap_ms", "decap_ms"]
E1_METRICS = ["revoke_offset_s", "exposure_s", "exposure_msgs", "revocation_complete_ms",
              "revocation_crypto_ms", "revocation_ctrl_bytes", "lat_median_ms", "lat_p95_ms",
              "cpu_kas_pct", "cpu_gk_server_pct", "cpu_abe_authority_pct"]
CONTAINERS = ["publisher", "sub_authorized", "mosquitto", "registry", "gk_server", "kas",
              "abe_authority"]


def load_runs(host: str) -> pd.DataFrame:
    base = ROOT / f"results_{host}_version"
    df = pd.read_csv(base / "summary" / "m" / "runs.csv")
    df["host"] = host
    df["label"] = df["approach"].map(LABEL)
    t0 = {r: json.loads((base / r / "metadata.json").read_text(encoding="utf-8"))["t0_ns"]
          for r in df["run_id"]}
    df["t0_ns"] = df["run_id"].map(t0)
    df["revoke_offset_s"] = (df["revoked_ts_ns"] - df["t0_ns"]) / 1e9
    # Messages missing from the publish schedule in the measured window (10 Hz x window):
    # ~0 on a healthy host; large when the VM was paused (publisher logs publish_skipped).
    expected = (df["duration_s"] - df["warmup_s"]) * df["rate_hz"]
    df["schedule_missing_msgs"] = (expected - df["msgs_measured"] / df["n_subscribers"]).round()
    df["e1_mode"] = df.apply(_e1_mode, axis=1)
    return df


def _e1_mode(r) -> str | None:
    if r["experiment"] != "E1":
        return None
    if r["approach"] != "kas":
        return LABEL[r["approach"]]
    kind = "rotate" if str(r["kas_rotate_on_revoke"]).lower() == "true" else "cached"
    return f"KAS {kind} TTL{int(r['kas_cache_ttl_s'])}"


def long_table(df: pd.DataFrame, keys: list[str], metrics: list[str]) -> pd.DataFrame:
    rows = []
    for group, g in df[df["status"] == "ok"].groupby(keys, dropna=False, sort=False, observed=True):
        group = group if isinstance(group, tuple) else (group,)
        for m in metrics:
            if m not in g:
                continue
            vals = g[m].dropna().tolist()
            if not vals:
                continue
            mean, lo, hi = ci95(vals)
            rows.append({**dict(zip(keys, group)), "metric": m, "mean": mean, "ci95_low": lo,
                         "ci95_high": hi, "median": float(pd.Series(vals).median()),
                         "min": min(vals), "max": max(vals), "runs": len(vals)})
    return pd.DataFrame(rows)


def fmt(mean, lo, hi) -> str:
    if mean is None or pd.isna(mean):
        return "—"
    def f(x):
        if x is None or pd.isna(x):
            return "?"
        a = abs(x)
        return f"{x:.0f}" if a >= 100 else f"{x:.1f}" if a >= 10 else f"{x:.2f}" if a >= 0.1 else f"{x:.3f}"
    if lo is None or pd.isna(lo) or abs(hi - lo) < 1e-12:
        return f(mean)
    return f"{f(mean)} [{f(lo)}, {f(hi)}]"


def wide(long: pd.DataFrame, index: list[str], metrics: list[str], col: str = "metric") -> pd.DataFrame:
    d = long[long["metric"].isin(metrics)].copy()
    d["value"] = [fmt(m, lo, hi) for m, lo, hi in zip(d["mean"], d["ci95_low"], d["ci95_high"])]
    out = d.pivot_table(index=index, columns=col, values="value", aggfunc="first", sort=False, observed=True)
    return out[[m for m in metrics if m in out.columns]].reset_index()


# --------------------------------------------------------------------------------------- S
_KV = re.compile(r"(\w+)=([\w.\[\]',]+)")


def security_rows(host: str, runs: pd.DataFrame) -> pd.DataFrame:
    base = ROOT / f"results_{host}_version"
    rows = []
    for run_id in runs.loc[runs["experiment"] == "S", "run_id"]:
        for r in pd.read_csv(base / run_id / "security.csv").to_dict("records"):
            kv = dict(_KV.findall(str(r["observed"])))
            members = re.findall(r"(\d+):([\w,]+)", str(r["observed"]))
            rows.append({"host": host, "run_id": run_id, "approach": r["approach"],
                         "test": r["test"], "expected": r["expected"], "pass": r["pass"],
                         "canary": _int(kv.get("canary")), "published": _int(kv.get("published")),
                         "accepted": _int(kv.get("accepted")), "received": _int(kv.get("received")),
                         "member_rejections": len(members),
                         "member_rejections_expected": sum(1 for _, why in members
                                                           if why == r["expected"])})
    return pd.DataFrame(rows)


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def security_summary(sec: pd.DataFrame) -> pd.DataFrame:
    """The planned 'main measurements' of S1-S3, as rates over all runs of a host x approach."""
    out = []
    for (host, approach), g in sec.groupby(["host", "approach"], sort=False, observed=True):
        def rows(test):
            return g[g["test"] == test]
        s1a, s1b, s2 = rows("S1a_capture"), rows("S1b_mosquitto_db"), rows("S2_unauthorized")
        s3 = g[g["test"].str.startswith("S3_") & ~g["test"].isin(["S3_injections", "S3_no_extra_accepts"])]
        protected = approach != "tls_only"
        out.append({
            "host": host, "approach": approach, "label": LABEL[approach], "runs": g["run_id"].nunique(),
            "S1a_payloads_published": int(s1a["published"].sum()),
            "S1a_payloads_recovered_by_broker_view": int(s1a["canary"].sum()),
            "S1b_payloads_recovered_from_mosquitto_db": int(s1b["canary"].sum()),
            "S1_plaintext_recovery_pct": 100 * s1a["canary"].sum() / max(1, s1a["published"].sum()),
            "S2_messages_received": int(s2["received"].fillna(0).sum()) if protected else None,
            "S2_messages_decrypted": int(s2["accepted"].fillna(0).sum()),
            "S2_unauthorized_decryption_pct": (100 * s2["accepted"].sum() / max(1, s2["received"].sum())
                                               if protected else 100.0),
            "S3_injections": len(s3) if protected else None,
            "S3_member_rejections": int(s3["member_rejections"].sum()) if protected else None,
            "S3_rejected_with_expected_reason_pct": (100 * s3["member_rejections_expected"].sum()
                                                     / max(1, s3["member_rejections"].sum())
                                                     if protected else None),
            "S3_no_extra_accepts_pass": (int((rows("S3_no_extra_accepts")["pass"] == "pass").sum())
                                         if protected else None),
            "tests_passed": int((g["pass"] == "pass").sum()),
            "tests_failed": int((g["pass"] == "fail").sum()),
        })
    return pd.DataFrame(out)


# ------------------------------------------------------------------------------------ main
def main(argv=None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", nargs="+", default=["Luis", "Pedro"])
    ap.add_argument("--out", type=Path, default=ROOT / "report_data")
    args = ap.parse_args(argv)
    out = args.out
    (out / "long").mkdir(parents=True, exist_ok=True)

    runs = pd.concat([load_runs(h) for h in args.hosts], ignore_index=True)
    runs["approach"] = pd.Categorical(runs["approach"], ORDER, ordered=True)
    runs = runs.sort_values(["host", "experiment", "approach", "n_subscribers", "run_id"])
    e0, e1 = runs[runs["experiment"] == "E0"], runs[runs["experiment"] == "E1"]
    k0 = ["host", "approach", "label", "n_subscribers"]

    # data quality / testbed
    dq = []
    for host, g in runs.groupby("host"):
        meta = json.loads((ROOT / f"results_{host}_version" / g["run_id"].iloc[0] / "metadata.json")
                          .read_text(encoding="utf-8"))
        r1 = g[g["experiment"] == "E1"]["revoke_offset_s"]
        dq.append({"host": host, "platform": meta["host"]["platform"], "cpu_count": meta["host"]["cpu_count"],
                   "docker": meta["docker"]["version"], "docker_os": meta["docker"]["os"],
                   "vm_kernel": meta["docker"]["kernel"], "cgroup": meta["docker"]["cgroup_version"],
                   "vm_mem_gib": round(meta["docker"]["mem_total"] / 2**30, 1),
                   "app_image": meta["images"]["ztt-app:latest"][:19],
                   "first_t0": pd.to_datetime(g["t0_ns"].min(), unit="ns"),
                   "last_t0": pd.to_datetime(g["t0_ns"].max(), unit="ns"),
                   "runs": len(g), "runs_ok": int((g["status"] == "ok").sum()),
                   "lost_msgs_total": int(g["lost"].sum()),
                   "runs_with_schedule_gaps_gt5": int((g["schedule_missing_msgs"] > 5).sum()),
                   "schedule_missing_msgs_mean_E0": round(g[g["experiment"] == "E0"]["schedule_missing_msgs"].mean(), 1),
                   "e1_revoke_offset_min_s": round(r1.min(), 2), "e1_revoke_offset_median_s": round(r1.median(), 2),
                   "e1_revoke_offset_max_s": round(r1.max(), 2),
                   "e1_runs_revoked_late_gt0p5s": int((r1 > 40.05 + 0.5).sum()),
                   "e0_rotations_not_fully_distributed": int(g["rotations_not_fully_distributed"].fillna(0).sum()),
                   "e1_exposure_censored": int((g["exposure_censored"].astype(str).str.lower() == "true").sum()),
                   "measured_deliveries": int(g["msgs_measured"].sum())})
    pd.DataFrame(dq).to_csv(out / "data_quality.csv", index=False)

    # E0-A / E0-B / resources
    e0a = long_table(e0, k0, E0A_METRICS)
    e0b = long_table(e0[e0["approach"] != "tls_only"], k0, E0B_METRICS)
    res_cols = [f"{p}_{c}_{u}" for c in CONTAINERS for p, u in (("cpu", "pct"), ("mem", "mb"))]
    res = long_table(runs[runs["experiment"].isin(["E0", "E1"])],
                     ["host", "experiment", "approach", "label", "n_subscribers", "e1_mode"], res_cols)
    e0a.to_csv(out / "long" / "e0a_latency.csv", index=False)
    e0b.to_csv(out / "long" / "e0b_rotation.csv", index=False)
    res.to_csv(out / "long" / "resources.csv", index=False)

    # E1
    e1l = long_table(e1, ["host", "e1_mode", "approach"], E1_METRICS)
    e1l["e1_mode"] = pd.Categorical(e1l["e1_mode"], E1_ORDER, ordered=True)
    e1l = e1l.sort_values(["host", "e1_mode"])
    reasons = (e1.groupby(["host", "e1_mode"], observed=True)["revoked_rejection_reason"]
               .agg(lambda s: "/".join(sorted(set(s.dropna())))).rename("revoked_rejection_reason"))
    e1l.to_csv(out / "long" / "e1_revocation.csv", index=False)
    e1[["host", "run_id", "e1_mode", "seed", "revoke_offset_s", "exposure_s", "exposure_msgs",
        "revocation_complete_ms", "revocation_crypto_ms", "revocation_ctrl_bytes",
        "revoked_rejection_reason", "exposure_censored", "schedule_missing_msgs"]].to_csv(
        out / "e1_runs.csv", index=False)

    # bench (isolated microbenchmark, 1 CPU)
    bench = pd.concat([pd.read_csv(ROOT / f"results_{h}_version" / "bench" / "bench.csv").assign(host=h)
                       for h in args.hosts], ignore_index=True)
    bench["label"] = bench["approach"].map(LABEL)
    bench["median_ms"], bench["p95_ms"] = bench["median_us"] / 1000, bench["p95_us"] / 1000
    bench.to_csv(out / "long" / "bench.csv", index=False)

    # S
    sec = pd.concat([security_rows(h, runs[runs["host"] == h]) for h in args.hosts], ignore_index=True)
    sec.to_csv(out / "long" / "s_tests_per_run.csv", index=False)
    s_pass = sec.groupby(["host", "approach", "test", "expected"], sort=False, observed=True)["pass"].agg(
        runs="count", passed=lambda x: (x == "pass").sum(), failed=lambda x: (x == "fail").sum(),
        na=lambda x: (x == "n/a").sum()).reset_index()
    s_pass.to_csv(out / "long" / "s_pass_counts.csv", index=False)
    s_sum = security_summary(sec)
    s_sum.to_csv(out / "s_main_measurements.csv", index=False)

    # cross-host replication: same metric, both hosts, and whether the ranking agrees
    ch = []
    for name, d, keys in (("E0", pd.concat([e0a, e0b]), ["approach", "n_subscribers"]),
                          ("E1", e1l.rename(columns={"e1_mode": "mode"}), ["mode"])):
        p = d.pivot_table(index=keys + ["metric"], columns="host", values="mean", observed=True).reset_index()
        p.insert(0, "experiment", name)
        ch.append(p)
    ch = pd.concat(ch, ignore_index=True)
    if {"Luis", "Pedro"} <= set(ch.columns):
        ch["ratio_Luis_over_Pedro"] = ch["Luis"] / ch["Pedro"]
    ch.to_csv(out / "cross_host.csv", index=False)

    # wide, formatted report tables per host
    for host in args.hosts:
        t = out / "tables" / host
        t.mkdir(parents=True, exist_ok=True)
        a, b = e0a[e0a["host"] == host], e0b[e0b["host"] == host]
        wide(a, ["label", "n_subscribers"], ["lat_median_ms", "lat_p95_ms", "lost"]).to_csv(
            t / "T_E0A_latency.csv", index=False)
        wide(b, ["label", "n_subscribers"], ["lat_post_rot_median_ms", "lat_post_rot_p95_ms"]).to_csv(
            t / "T_E0B_post_rotation_latency.csv", index=False)
        wide(b, ["label", "n_subscribers"],
             ["distribution_lag_ms", "ctrl_bytes_per_rotation", "ctrl_msgs_per_rotation",
              "keygen_cost_ms", "kas_request_ms", "encap_ms", "decap_ms"]).to_csv(
            t / "T_E0B_key_update_overhead.csv", index=False)
        r = res[(res["host"] == host) & (res["experiment"] == "E0")]
        wide(r, ["label", "n_subscribers"], res_cols).dropna(axis=1, how="all").to_csv(
            t / "T_E0A_resources.csv", index=False)
        e = e1l[e1l["host"] == host]
        w = wide(e, ["e1_mode"], ["revoke_offset_s", "exposure_s", "exposure_msgs", "revocation_complete_ms",
                                   "revocation_crypto_ms", "revocation_ctrl_bytes", "lat_p95_ms"])
        w = w.merge(reasons.loc[host].reset_index(), on="e1_mode", how="left")
        w.to_csv(t / "T_E1_revocation.csv", index=False)
        bh = bench[bench["host"] == host]
        bh[["bench", "label", "n", "iterations", "median_ms", "p95_ms", "ops_per_s", "bytes"]].round(4).to_csv(
            t / "T_bench.csv", index=False)
        sp = s_pass[s_pass["host"] == host].copy()
        sp["cell"] = sp.apply(lambda x: "n/a" if x["na"] == x["runs"] else f"{x['passed']}/{x['runs']}", axis=1)
        sp.pivot_table(index="test", columns="approach", values="cell", aggfunc="first",
                       observed=True).reset_index().to_csv(t / "T_S_security.csv", index=False)
        s_sum[s_sum["host"] == host].to_csv(t / "T_S_main_measurements.csv", index=False)

    sys.stdout.write(f"wrote {out}\n")


if __name__ == "__main__":
    main()
