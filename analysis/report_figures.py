"""Report figures (IEEE single-column, vector PDF + PNG preview) from report_data/.

    python analysis/report_data.py && python analysis/report_figures.py [--host Luis]

Fig. 1  P95 latency per N: all messages | 2 s after a rotation           (E0-A / E0-B)
Fig. 2  Key-update overhead per N: distribution lag | control traffic    (E0-B)
Fig. 3  Cost of key operations per N (isolated microbenchmark)          (E0-B / E1)
Fig. 4  Revocation exposure per mode: mean, 95 % CI and the 10 runs     (E1)

Design: N is categorical (5, 20, 50 evenly spaced); log axes carry plain-number ticks;
overlapping approaches are offset sideways; every explanation lives in the legend, never
inside the plot area. Colour follows the approach (fixed order); each approach also has its
own marker, so the figures survive grey-scale print.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "report_data"

COLOR = {"gk": "#257de0", "kas": "#f47230", "abe": "#00b894", "tls_only": "#8a8a8a"}
MARKER = {"gk": "o", "kas": "s", "abe": "^", "tls_only": "D"}
LABEL = {"gk": "GK", "kas": "KAS", "abe": "CP-ABE", "tls_only": "TLS-only"}
DODGE = {"tls_only": -0.15, "gk": -0.05, "kas": 0.05, "abe": 0.15}
INK, INK2, GRID, AXIS, SHADE = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#f1f1f1"
COL_W = 3.5  # IEEE single column, inches
NS = [5, 20, 50]

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Arial", "DejaVu Sans"],
    "font.size": 7.5, "axes.titlesize": 7.5, "axes.labelsize": 7.5,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 6.8,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.titlecolor": INK, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.5, "axes.axisbelow": True,
    "lines.linewidth": 1.4, "lines.markersize": 4.5, "savefig.dpi": 300, "pdf.fonttype": 42,
    "legend.frameon": False, "legend.handlelength": 1.8, "legend.columnspacing": 1.0,
})


def _plain(v, _pos=None) -> str:
    """Tick label without powers of ten: 0.1, 1, 10, 1,000."""
    if v >= 1:
        return f"{v:,.0f}"
    return f"{v:g}"


def _log_y(ax, ticks):
    ax.set_yscale("log")
    ax.yaxis.set_major_locator(FixedLocator(ticks))
    ax.yaxis.set_minor_locator(NullLocator())
    ax.yaxis.set_major_formatter(FuncFormatter(_plain))
    ax.set_ylim(ticks[0], ticks[-1])


def _n_axis(ax, shade=True):
    ax.set_xticks(range(len(NS)), [str(n) for n in NS])
    ax.set_xlim(-0.45, len(NS) - 0.55)
    ax.set_xlabel("Subscribers $N$")
    ax.grid(axis="x", visible=False)
    if shade:  # N = 50: the single-process subscriber emulator is CPU-saturated
        ax.axvspan(1.5, 2.55, color=SHADE, zorder=0, lw=0)


def _series(ax, d, approach, metric, scale=1.0, ls=None):
    s = d[(d["approach"] == approach) & (d["metric"] == metric)].sort_values("n_subscribers")
    if s.empty:
        return
    x = [NS.index(n) + DODGE[approach] for n in s["n_subscribers"]]
    y = s["mean"] * scale
    err = [(y - s["ci95_low"] * scale).clip(lower=0), (s["ci95_high"] * scale - y).clip(lower=0)]
    ax.errorbar(x, y, yerr=err, color=COLOR[approach], marker=MARKER[approach], capsize=1.8,
                elinewidth=0.8, capthick=0.8, markeredgecolor="white", markeredgewidth=0.5,
                ls=ls or ("--" if approach == "tls_only" else "-"), zorder=3)


def _handle(approach, ls=None, label=None, marker=None):
    return Line2D([], [], color=COLOR[approach], marker=marker or MARKER[approach],
                  markeredgecolor="white", markeredgewidth=0.5,
                  ls=ls or ("--" if approach == "tls_only" else "-"), label=label or LABEL[approach])


SATURATED = Patch(facecolor=SHADE, edgecolor="none", label="$N=50$: emulator saturated")


def _save(fig, out: Path, name: str):
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight", pad_inches=0.02)
    fig.savefig(out / f"{name}.png", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


# ---------------------------------------------------------------------------- Fig. 1
def fig_latency(host, out):
    a = pd.read_csv(DATA / "long" / "e0a_latency.csv")
    b = pd.read_csv(DATA / "long" / "e0b_rotation.csv")
    a, b = a[a.host == host], b[b.host == host]
    fig, (l, r) = plt.subplots(1, 2, figsize=(COL_W, 2.15), sharey=True)
    for ax in (l, r):
        _n_axis(ax)
    _log_y(l, [10, 30, 100, 300, 1000, 3000, 10000])
    for ap in ["tls_only", "gk", "kas", "abe"]:
        _series(l, a, ap, "lat_p95_ms")
    for ap in ["gk", "kas", "abe"]:
        _series(r, b, ap, "lat_post_rot_p95_ms")
    l.set_title("(a) All messages")
    r.set_title("(b) 2 s after a key rotation")
    l.set_ylabel("P95 latency (ms)")
    handles = [_handle(ap) for ap in ["tls_only", "gk", "kas", "abe"]] + [SATURATED]
    fig.legend(handles=handles, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.14))
    fig.tight_layout(w_pad=0.8)
    _save(fig, out, "fig1_latency_p95")


# ---------------------------------------------------------------------------- Fig. 2
def fig_overhead(host, out):
    b = pd.read_csv(DATA / "long" / "e0b_rotation.csv")
    b = b[b.host == host]
    fig, (l, r) = plt.subplots(1, 2, figsize=(COL_W, 2.05))
    for ax in (l, r):
        _n_axis(ax)
    _log_y(l, [10, 30, 100, 300, 1000, 3000, 10000])
    _log_y(r, [1, 3, 10, 30, 100])
    for ap in ["gk", "kas", "abe"]:
        _series(l, b, ap, "distribution_lag_ms")
        _series(r, b, ap, "ctrl_bytes_per_rotation", scale=1 / 1024)
    l.set_title("(a) Distribution lag")
    l.set_ylabel("Time (ms)")
    r.set_title("(b) Control traffic per rotation")
    r.set_ylabel("Traffic (KiB)")
    handles = [_handle(ap) for ap in ["gk", "kas", "abe"]] + [SATURATED]
    fig.legend(handles=handles, loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.08))
    fig.tight_layout(w_pad=1.0)
    _save(fig, out, "fig2_key_update_overhead")


# ---------------------------------------------------------------------------- Fig. 3
def fig_keyops(host, out):
    d = pd.read_csv(DATA / "long" / "bench.csv")
    d = d[d.host == host]
    gk = d[d.bench == "gk_rotation"].set_index("n")["median_ms"]
    rev = d[d.bench == "abe_revocation"].set_index("n")["median_ms"]
    enc = float(d.loc[d.bench == "abe_encap", "median_ms"].iloc[0])
    wrap = float(d.loc[d.bench == "kas_request_wrap", "median_ms"].iloc[0])
    fig, ax = plt.subplots(figsize=(COL_W, 2.25))
    _n_axis(ax, shade=False)
    _log_y(ax, [0.1, 1, 10, 100, 1000, 10000])
    st = dict(markeredgecolor="white", markeredgewidth=0.5, zorder=3)
    series = [
        ("gk", [gk[n] for n in NS], "o", "-", -0.06, "GK rotation (DEK + $N$ wraps)"),
        ("kas", [wrap * n for n in NS], "s", "--", 0.06, "KAS: $N$ × per-request wrap (derived)"),
        ("abe", [enc] * 3, "^", "-", 0.0, "CP-ABE rotation (one encapsulation)"),
        ("abe", [rev[n] for n in NS], "v", ":", 0.0, "CP-ABE revocation ($N{-}1$ user keys)"),
    ]
    handles = []
    for ap, ys, mk, ls, dx, lab in series:
        ax.plot([i + dx for i in range(3)], ys, color=COLOR[ap], marker=mk, ls=ls, **st)
        handles.append(_handle(ap, ls=ls, label=lab, marker=mk))
    ax.set_ylabel("Median time (ms)")
    fig.legend(handles=handles, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.17),
               handlelength=2.4)
    fig.tight_layout()
    _save(fig, out, "fig3_key_operation_cost")


# ---------------------------------------------------------------------------- Fig. 4
def fig_exposure(host, out):
    e = pd.read_csv(DATA / "long" / "e1_revocation.csv")
    runs = pd.read_csv(DATA / "e1_runs.csv")
    e, runs = e[e.host == host], runs[runs.host == host]
    order = ["GK", "KAS rotate TTL15", "KAS rotate TTL30", "CP-ABE", "KAS cached TTL15",
             "KAS cached TTL30"]
    names = {"GK": "GK", "KAS rotate TTL15": "KAS, rotate, TTL 15 s",
             "KAS rotate TTL30": "KAS, rotate, TTL 30 s", "CP-ABE": "CP-ABE",
             "KAS cached TTL15": "KAS, cached, TTL 15 s", "KAS cached TTL30": "KAS, cached, TTL 30 s"}
    ap_of = {"GK": "gk", "CP-ABE": "abe"}
    # analytic bound for cached keys: min(fetch + TTL, epoch end) - revoke
    # (key fetched at the epoch start, 30 s; epoch end 60 s; revocation 40.05 s)
    bound = {"KAS cached TTL15": 30 + 15 - 40.05, "KAS cached TTL30": min(30 + 30, 60) - 40.05}
    ZERO, LO, HI = 3e-4, 7e-4, 40  # runs with no exposure sit at ZERO, left of an axis break
    fig, ax = plt.subplots(figsize=(COL_W, 2.2))
    for i, m in enumerate(order):
        ap = ap_of.get(m, "kas")
        s = e[e.e1_mode == m].set_index("metric")
        mean, lo, hi = s.loc["exposure_s", ["mean", "ci95_low", "ci95_high"]]
        pts = runs.loc[runs.e1_mode == m, "exposure_s"]
        ax.scatter(pts.where(pts > 0, ZERO), [i + 0.22] * len(pts), s=7, color=COLOR[ap],
                   alpha=0.55, lw=0, zorder=2)
        ax.errorbar(mean, i, xerr=[[mean - max(lo, LO)], [hi - mean]], fmt=MARKER[ap], ms=5,
                    color=COLOR[ap], markeredgecolor="white", markeredgewidth=0.5,
                    elinewidth=0.9, capsize=1.8, zorder=3)
        if m in bound:
            ax.plot([bound[m]] * 2, [i - 0.32, i + 0.32], color=INK, lw=1.1, zorder=4)
    ax.set_xscale("log")
    ticks = [ZERO, 1e-3, 1e-2, 0.1, 1, 10]
    ax.xaxis.set_major_locator(FixedLocator(ticks))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.xaxis.set_major_formatter(FuncFormatter(
        lambda v, _p: "0" if v < 5e-4 else ("1 ms" if v < 5e-3 else "10 ms" if v < 5e-2 else
                                            "0.1 s" if v < 0.5 else f"{v:g} s")))
    ax.set_xlim(2e-4, HI)
    ax.axvspan(4.2e-4, 6.2e-4, color="white", zorder=1)  # axis break between 0 and the log scale
    tr = ax.get_xaxis_transform()  # x in data, y in axes fraction: "//" on the x axis
    for x0 in (4.3e-4, 5.3e-4):
        ax.plot([x0, x0 * 1.12], [-0.025, 0.025], color=INK2, lw=0.8, transform=tr,
                clip_on=False, zorder=5)
    ax.set_yticks(range(len(order)), [names[m] for m in order])
    ax.set_ylim(len(order) - 0.45, -0.6)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Exposure after revocation")
    handles = [Line2D([], [], color=INK2, marker="o", ls="none", ms=4.5,
                      label="Mean, 95 % CI"),
               Line2D([], [], color=INK2, marker="o", ls="none", ms=2.6, alpha=0.55,
                      label="Individual runs (10)"),
               Line2D([], [], color=INK, marker="|", ls="none", ms=7, mew=1.1,
                      label="Bound min($t_f$+TTL, $t_e$)$-t_r$")]
    handles += [Patch(facecolor=COLOR[a], label=LABEL[a]) for a in ["gk", "kas", "abe"]]
    fig.legend(handles=handles, loc="lower center", ncol=3, bbox_to_anchor=(0.55, -0.17),
               handlelength=1.2)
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
