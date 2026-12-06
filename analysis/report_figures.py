"""Report figures (IEEE single-column, vector PDF + PNG preview) from report_data/.

    python analysis/report_data.py && python analysis/report_figures.py [--host Luis]

Fig. 1  P95 latency vs N: all messages | 2 s after a rotation             (E0-A / E0-B)
Fig. 2  Key-update overhead vs N: distribution lag | control bytes        (E0-B)
Fig. 3  Cost of key operations vs N (isolated microbenchmark)            (E0-B / E1)
Fig. 4  Revocation exposure per mode, with the 10 individual runs        (E1)

Colour follows the approach (fixed order, reference palette slots 1-3; the plaintext
baseline is neutral grey). Every series also has its own marker and a direct label, so
identity never depends on colour alone (print, colour-vision deficiency).
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.ticker import FixedLocator, LogLocator, NullFormatter  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "report_data"

COLOR = {"gk": "#257de0", "kas": "#f47230", "abe": "#00b894", "tls_only": "#8a8a8a"}
MARKER = {"gk": "o", "kas": "s", "abe": "^", "tls_only": "D"}
LABEL = {"gk": "GK", "kas": "KAS", "abe": "CP-ABE", "tls_only": "TLS-only"}
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
COL_W = 3.5  # IEEE single column, inches
NS = [5, 20, 50]

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Arial", "DejaVu Sans"],
    "font.size": 7.5, "axes.titlesize": 7.5, "axes.labelsize": 7.5,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.titlecolor": INK, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.5, "axes.axisbelow": True,
    "lines.linewidth": 1.5, "lines.markersize": 4.5, "savefig.dpi": 300, "pdf.fonttype": 42,
})


def _n_axis(ax):
    ax.set_xscale("log")
    ax.xaxis.set_major_locator(FixedLocator(NS))
    ax.xaxis.set_minor_formatter(NullFormatter())
    ax.set_xticklabels([str(n) for n in NS])
    ax.set_xlim(4, 64)
    ax.set_xlabel("Subscribers $N$")
    ax.grid(axis="x", visible=False)


def _saturation(ax):
    """N = 50: the subscriber emulator is CPU-saturated (threats to validity)."""
    ax.axvspan(35, 64, color="#f3f3f3", zorder=0, lw=0)


def _series(ax, d, approach, metric, label_end=True, dy=1.0):
    s = d[(d["approach"] == approach) & (d["metric"] == metric)].sort_values("n_subscribers")
    if s.empty:
        return
    x, y = s["n_subscribers"], s["mean"]
    err = [(y - s["ci95_low"]).clip(lower=0), (s["ci95_high"] - y).clip(lower=0)]
    ax.errorbar(x, y, yerr=err, color=COLOR[approach], marker=MARKER[approach], capsize=2,
                elinewidth=0.8, capthick=0.8, markeredgecolor="white", markeredgewidth=0.6,
                ls="--" if approach == "tls_only" else "-", label=LABEL[approach], zorder=3)
    if label_end:
        ax.annotate(LABEL[approach], (x.iloc[-1], y.iloc[-1] * dy), xytext=(4, 0),
                    textcoords="offset points", va="center", fontsize=6.5, color=INK)


def _save(fig, out: Path, name: str):
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight", pad_inches=0.02)
    fig.savefig(out / f"{name}.png", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def fig_latency(host, out):
    a = pd.read_csv(DATA / "long" / "e0a_latency.csv")
    b = pd.read_csv(DATA / "long" / "e0b_rotation.csv")
    a, b = a[a.host == host], b[b.host == host]
    fig, (l, r) = plt.subplots(1, 2, figsize=(COL_W, 1.85), sharey=True)
    for ax in (l, r):
        _saturation(ax)
        _n_axis(ax)
        ax.set_yscale("log")
    # labels for the left panel: the three protected lines overlap, so one shared label
    for ap in ["tls_only", "gk", "kas", "abe"]:
        _series(l, a, ap, "lat_p95_ms", label_end=False)
    l.text(4.4, 2200, "GK, KAS, CP-ABE overlap\nat N = 5 and 20", fontsize=6.0, color=INK2,
           va="center")
    dys = {"gk": 0.8, "kas": 1.25, "abe": 1.0}
    for ap in ["gk", "kas", "abe"]:
        _series(r, b, ap, "lat_post_rot_p95_ms", dy=dys[ap])
    l.set_title("(a) All messages")
    r.set_title("(b) 2 s after a key rotation")
    l.set_ylabel("P95 latency (ms)")
    l.set_ylim(15, 8000)
    for ax in (l, r):
        ax.text(48, 16.5, "emulator\nsaturated", fontsize=5.5, color=INK2, ha="center",
                va="bottom")
    h, lab = r.get_legend_handles_labels()
    th, tl = l.get_legend_handles_labels()
    fig.legend([th[tl.index("TLS-only")]] + h, ["TLS-only"] + lab, loc="upper center", ncol=4,
               frameon=False, bbox_to_anchor=(0.5, 1.10), handlelength=1.8, columnspacing=1.2)
    fig.tight_layout(w_pad=0.6)
    _save(fig, out, "fig1_latency_p95")


def fig_overhead(host, out):
    b = pd.read_csv(DATA / "long" / "e0b_rotation.csv")
    b = b[b.host == host]
    fig, (l, r) = plt.subplots(1, 2, figsize=(COL_W, 1.75))
    for ax in (l, r):
        _saturation(ax)
        _n_axis(ax)
        ax.set_yscale("log")
    dl = {"gk": 1.0, "kas": 1.0, "abe": 1.0}
    for ap in ["gk", "kas", "abe"]:
        _series(l, b, ap, "distribution_lag_ms", dy=dl[ap])
        s = b[(b.approach == ap) & (b.metric == "ctrl_bytes_per_rotation")].copy()
        s[["mean", "ci95_low", "ci95_high"]] = s[["mean", "ci95_low", "ci95_high"]] / 1024
        _series(r, s, ap, "ctrl_bytes_per_rotation", label_end=(ap == "abe"))
    r.annotate("GK ≈ KAS", (50, 20.5), xytext=(4, 0), textcoords="offset points", va="center",
               fontsize=6.5, color=INK)
    l.set_ylim(5, 9000)
    r.set_ylim(1.5, 150)
    l.set_title("(a) Distribution lag")
    l.set_ylabel("ms (log)")
    r.set_title("(b) Control traffic per rotation")
    r.set_ylabel("KiB (log)")
    h, lab = l.get_legend_handles_labels()
    fig.legend(h, lab, loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.5, 1.10),
               handlelength=1.8)
    fig.tight_layout(w_pad=1.2)
    _save(fig, out, "fig2_key_update_overhead")


def fig_keyops(host, out):
    d = pd.read_csv(DATA / "long" / "bench.csv")
    d = d[d.host == host]
    fig, ax = plt.subplots(figsize=(COL_W, 2.0))
    _n_axis(ax)
    ax.set_yscale("log")
    g = d[d.bench == "gk_rotation"].sort_values("n")
    rev = d[d.bench == "abe_revocation"].sort_values("n")
    enc = float(d.loc[d.bench == "abe_encap", "median_ms"].iloc[0])
    wrap = float(d.loc[d.bench == "kas_request_wrap", "median_ms"].iloc[0])
    style = dict(markeredgecolor="white", markeredgewidth=0.6, zorder=3)
    ax.plot(g.n, g.median_ms, color=COLOR["gk"], marker="o", lw=3.2, ms=6.5, **style)
    ax.plot(NS, [wrap * n for n in NS], color=COLOR["kas"], marker="s", ls="--", lw=1.3, **style)
    ax.plot(NS, [enc] * 3, color=COLOR["abe"], marker="^", **style)
    ax.plot(rev.n, rev.median_ms, color=COLOR["abe"], marker="v", ls=":", **style)
    notes = [(8, 0.17, "GK rotation: DEK + $N$ wraps (solid)\n"
              "KAS: $N$ × per-request wrap, derived (dashed)"),
             (4.4, enc * 2.4, "CP-ABE rotation: 1 encapsulation, independent of $N$"),
             (4.4, 2600, "CP-ABE revocation: user keys for $N{-}1$ members (dotted)")]
    for x, y, t in notes:
        ax.text(x, y, t, va="center", ha="left", fontsize=6.3, color=INK)
    ax.set_ylabel("Median time (ms, log)")
    ax.set_xlim(4, 64)
    ax.set_ylim(0.05, 8000)
    fig.tight_layout()
    _save(fig, out, "fig3_key_operation_cost")


def fig_exposure(host, out):
    e = pd.read_csv(DATA / "long" / "e1_revocation.csv")
    runs = pd.read_csv(DATA / "e1_runs.csv")
    e, runs = e[e.host == host], runs[runs.host == host]
    order = ["GK", "KAS rotate TTL15", "KAS rotate TTL30", "CP-ABE", "KAS cached TTL15",
             "KAS cached TTL30"]
    names = {"GK": "GK", "KAS rotate TTL15": "KAS, rotate, TTL 15 s",
             "KAS rotate TTL30": "KAS, rotate, TTL 30 s", "CP-ABE": "CP-ABE",
             "KAS cached TTL15": "KAS, cached, TTL 15 s", "KAS cached TTL30": "KAS, cached, TTL 30 s"}
    ap_of = lambda m: "gk" if m == "GK" else "abe" if m == "CP-ABE" else "kas"
    fig, ax = plt.subplots(figsize=(COL_W, 1.95))
    floor = 1e-3  # log axis: exposures below 1 ms are drawn at the floor
    for i, m in enumerate(order):
        s = e[(e.e1_mode == m)]
        mean = float(s.loc[s.metric == "exposure_s", "mean"].iloc[0])
        msgs = float(s.loc[s.metric == "exposure_msgs", "mean"].iloc[0])
        ap = ap_of(m)
        ax.barh(i, max(mean, floor) - floor, left=floor, height=0.55, color=COLOR[ap],
                alpha=0.85, lw=0, zorder=2)
        pts = runs.loc[runs.e1_mode == m, "exposure_s"].clip(lower=floor)
        ax.scatter(pts, [i] * len(pts), s=6, color=INK, alpha=0.6, lw=0, zorder=3)
        right = max(mean, float(pts.max()), floor)
        txt = f"{mean:.3g} s · {msgs:.3g} msg" if mean >= 0.1 else f"{mean * 1000:.0f} ms · {msgs:.1f} msg"
        if "cached" in m:
            right = max(right, 30 + (15 if "15" in m else 30) - 40.05, 19.95 if "30" in m else 0)
        ax.annotate(txt, (right, i), xytext=(6, 0), textcoords="offset points",
                    va="center", fontsize=6.3, color=INK)
    # analytic bound for the cached modes: min(fetch + TTL, epoch end) - revoke (fetch ~ 30 s,
    # epoch end 60 s, revoke 40.05 s)
    for i, b in ((4, 30 + 15 - 40.05), (5, min(30 + 30, 60) - 40.05)):
        ax.plot([b, b], [i - 0.4, i + 0.4], color=INK, lw=1.2, zorder=4)
    ax.set_xscale("log")
    ax.set_xlim(floor, 400)
    ax.set_yticks(range(len(order)))
    ax.set_yticklabels([names[m] for m in order])
    ax.invert_yaxis()
    ax.set_xlabel("Exposure after revocation (s, log scale)")
    ax.grid(axis="y", visible=False)
    ax.xaxis.set_major_locator(LogLocator(base=10, numticks=7))
    fig.tight_layout()
    _save(fig, out, "fig4_revocation_exposure")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="Luis")
    args = ap.parse_args(argv)
    out = DATA / "figures"
    out.mkdir(parents=True, exist_ok=True)
    fig_latency(args.host, out)
    fig_overhead(args.host, out)
    fig_keyops(args.host, out)
    fig_exposure(args.host, out)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
