"""Plots for the report (matplotlib, Agg backend). Each figure shows the mean over ok runs with
95 % CI error bars per approach; figures without data are skipped."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

APPROACH_ORDER = ["tls_only", "gk", "kas", "abe"]


def _bar(df: pd.DataFrame, metric: str, title: str, ylabel: str, path: Path, by: str = "approach") -> bool:
    from analysis.analyze import ci95

    if df.empty or metric not in df or df[metric].dropna().empty:
        return False
    groups = [g for g in APPROACH_ORDER if g in set(df[by])] if by == "approach" else sorted(set(df[by]))
    means, errs, labels = [], [], []
    for g in groups:
        mean, lo, hi = ci95(df[df[by] == g][metric].dropna().tolist())
        if mean is None:
            continue
        labels.append(str(g))
        means.append(mean)
        errs.append(0 if lo is None else mean - lo)
    if not labels:
        return False
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.bar(labels, means, yerr=errs, capsize=4, color="#4C72B0")
    ax.set_title(title)
    ax.set_ylabel(ylabel)
    if max(len(l) for l in labels) > 8:
        plt.setp(ax.get_xticklabels(), rotation=20, ha="right")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return True


def make_all(df: pd.DataFrame, out_dir: Path) -> list[Path]:
    out_dir = Path(out_dir)
    made = []
    if df.empty:
        return made
    ok = df[df["status"] == "ok"]
    e0, e1 = ok[ok["experiment"] == "E0"], ok[ok["experiment"] == "E1"]
    for n in sorted(e0["n_subscribers"].dropna().unique()) if not e0.empty else []:
        part = e0[e0["n_subscribers"] == n]
        for metric, title in (("lat_median_ms", "E0 end-to-end latency (median)"),
                              ("lat_p95_ms", "E0 end-to-end latency (P95)"),
                              ("lat_post_rot_p95_ms", "E0 latency, 2 s after rotations (P95)"),
                              ("distribution_lag_ms", "E0 key distribution lag"),
                              ("keygen_cost_ms", "E0 key generation / encapsulation per rotation"),
                              ("ctrl_bytes_per_rotation", "E0 control-plane bytes per rotation")):
            p = out_dir / f"e0_{metric}_n{int(n)}.png"
            if _bar(part, metric, f"{title}, N={int(n)}", metric, p):
                made.append(p)
        if "cpu_sub_authorized_pct" in part:
            p = out_dir / f"e0_cpu_per_client_n{int(n)}.png"
            if _bar(part, "cpu_sub_authorized_pct", f"E0 CPU per subscriber, N={int(n)}", "% of one CPU", p):
                made.append(p)
    if not e1.empty:
        e1 = e1.assign(mode=e1["approach"] + e1.apply(
            lambda r: f" rot={int(bool(r['kas_rotate_on_revoke']))} ttl={r['kas_cache_ttl_s']:g}"
            if r["approach"] == "kas" else "", axis=1))
        for metric, title in (("exposure_s", "E1 revocation exposure (s)"),
                              ("exposure_msgs", "E1 messages decrypted after revocation"),
                              ("revocation_complete_ms", "E1 time to new key state (ms)")):
            p = out_dir / f"e1_{metric}.png"
            if _bar(e1, metric, title, metric, p, by="mode"):
                made.append(p)
    return made
