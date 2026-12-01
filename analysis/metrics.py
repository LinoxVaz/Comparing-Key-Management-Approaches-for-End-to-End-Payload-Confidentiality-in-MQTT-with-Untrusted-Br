"""Per-run metrics (spec §10.3; definitions in DECISIONS P2b, P5 and P7). Standard library only.

A run is only `ok` if it is demonstrably complete: the controller's result.json exists with
every exit code 0, every client log ends with `stopped` (logs are flushed every 2 s, so a
killed container leaves a truncated log), there are exactly n_subscribers pool logs, something
was published in the measured window, and (E1) sub-revoked's log exists and it accepted
messages before the revocation. Otherwise the run is `incomplete` with the reason.

E0 latency      published.ts -> accepted.ts per pool member, joined on msg_id; messages
                published in warm-up are excluded. "Post-rotation" = messages published in the
                2 s after a rotation (the publisher's first use of a new epoch, i.e. its
                key_update for epoch > 0); windows are cut at the next rotation and the run end.
Distribution    per new kid: the latest member's first "holds the key" time (key_update = push,
lag             key_received = on-demand) minus the publisher's key_update; median over
                rotations that every member held (the others are counted, not hidden).
Key costs       only operations in the measured window and of epochs > 0 (no warm-up, no cold
                epoch 0; fairness rule 5).
Key-update      ctrl_bytes / ctrl messages received ('in' events, every participant) in the
overhead        measured window, per rotation.
E1 exposure     registry `revoked` -> sub-revoked's last accepted message (by publish time) and
                the number of messages published after `revoked` it still decrypted; flagged
                `exposure_censored` if that last message is within 1 s of the run end.
E1 revocation   from `revoked` to the new key state, using each party's FIRST update and
cost            requiring every remaining pool member: gk = revocation epoch (publisher + pool);
                abe = new member_version (pool) and the publisher's first kid with it;
                kas rotate=true = publisher key_update of the revocation epoch; kas rotate=false
                = 0 (no key state changes).
"""
from __future__ import annotations

import csv
import json
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

S, MS = 1_000_000_000, 1_000_000
POST_ROTATION_WINDOW_S = 2.0
CENSOR_MARGIN_S = 1.0
KEY_SERVICE_LOG = {"gk": "gk-server", "kas": "kas", "abe": "abe-authority"}
POOL_PREFIX = "sub-authorized-"
REVOKED_LOG = "sub-revoked-sub-revoked"


@dataclass
class Run:
    run_id: str
    dir: Path
    config: dict
    t0_ns: int | None
    scenario: list = field(default_factory=list)
    result: dict | None = None
    events: dict[str, list[dict]] = field(default_factory=dict)
    resources: list[dict] = field(default_factory=list)
    security: list[dict] | None = None
    missing: list[str] = field(default_factory=list)


def _jsonl(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # a truncated last line (container killed) must not lose the run
    return out


def load_run(results_dir: Path) -> Run:
    d = Path(results_dir)
    missing = []
    meta_path = d / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    if not meta:
        missing.append("metadata.json")
    result_path = d / "result.json"
    run = Run(run_id=meta.get("config", {}).get("run_id", d.name), dir=d,
              config=meta.get("config", {}), t0_ns=meta.get("t0_ns"),
              scenario=meta.get("scenario") or [], missing=missing,
              result=json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else None)
    for p in sorted(d.glob("*.jsonl")):
        if p.name == "resources.jsonl":
            run.resources = _jsonl(p)
        else:
            run.events[p.stem] = _jsonl(p)
    sec = d / "security.csv"
    if sec.exists():
        with sec.open(newline="", encoding="utf-8") as fh:
            run.security = list(csv.DictReader(fh))
    return run


def _median(xs):
    return statistics.median(xs) if xs else None


def _p95(xs):
    if not xs:
        return None
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def _epoch_of(kid) -> int | None:
    try:
        return int(kid.split(":")[-2])
    except (AttributeError, ValueError, IndexError):
        return None


def _mv_of(kid) -> int | None:
    try:
        return int(kid.split(":")[-1])
    except (AttributeError, ValueError, IndexError):
        return None


def _named(events, name):
    return [e for e in events if e.get("event") == name]


def _revoke_at(scenario) -> float | None:
    times = [ev.get("t") for ev in scenario or [] if ev.get("event") == "revoke"]
    return float(times[0]) if times else None


def _completeness(run: Run, pool: dict) -> list[str]:
    cfg, problems = run.config, list(run.missing)
    if run.t0_ns is None and "metadata.json" not in problems:
        problems.append("t0")
    if run.result is None:
        problems.append("result.json (run did not finish)")
    else:
        bad = {k: v for k, v in (run.result.get("exit_codes") or {}).items() if v != 0}
        if bad or not run.result.get("exit_codes"):
            problems.append(f"non-zero exit codes {bad}" if bad else "no exit codes")
    if "publisher" not in run.events:
        problems.append("publisher.jsonl")
    n = int(cfg.get("n_subscribers") or 0)
    if len(pool) != n:
        problems.append(f"pool logs {len(pool)}/{n}")
    clients = ["publisher", *pool] + ([REVOKED_LOG] if cfg.get("experiment") == "E1" else [])
    unfinished = [c for c in clients if c in run.events and not _named(run.events[c], "stopped")]
    if unfinished:
        problems.append("truncated logs (no stopped): " + ", ".join(unfinished))
    if cfg.get("experiment") == "S" and run.security is None:
        problems.append("security.csv")
    return problems


def run_metrics(run: Run) -> dict:
    cfg = run.config
    approach = cfg.get("approach")
    row = {k: cfg.get(k) for k in ("experiment", "approach", "n_subscribers", "rate_hz",
                                   "rotation_period_s", "kas_cache_ttl_s", "kas_rotate_on_revoke",
                                   "payload_bytes", "duration_s", "warmup_s", "drain_s", "qos",
                                   "key_wait_timeout_s", "denial_backoff_s", "seed")}
    row["cpu_limits"] = json.dumps(cfg.get("cpu_limits") or {}, sort_keys=True)
    row["revoke_at_s"] = _revoke_at(run.scenario)
    row["run_id"] = run.run_id
    pool = {k: v for k, v in run.events.items() if k.startswith(POOL_PREFIX)}
    problems = _completeness(run, pool)
    if problems:
        row.update(status="incomplete", status_reason="; ".join(problems))
        return row

    t0 = run.t0_ns
    warm_end = t0 + int(cfg.get("warmup_s", 0) * S)
    end = t0 + int(cfg.get("duration_s", 0) * S)
    in_window = lambda t: warm_end <= t <= end
    pub_events = run.events["publisher"]
    # Latency and loss start once every pool member holds the publisher's first key, if that
    # is after warm-up (slow start; pilot-e0-gk-n5-r02: epoch 0 at t0+11.5 s). Losses before
    # that are reported separately as lost_before_ready, never dropped silently.
    first_key = next((e.get("kid") for e in _named(pub_events, "key_update")
                      if _epoch_of(e.get("kid")) == 0), None)
    held = _first_per_member(pool, lambda e: e.get("event") in ("key_update", "key_received")
                             and e.get("kid") == first_key) if first_key else None
    measure_start = max(warm_end, max(held)) if held else warm_end
    row["ready_delay_s"] = (measure_start - warm_end) / S
    early = {e["msg_id"] for e in _named(pub_events, "published")
             if warm_end <= e["ts_ns"] < measure_start}
    row["lost_before_ready"] = sum(
        len(early - {e["msg_id"] for e in _named(ev, "accepted")}) for ev in pool.values())
    published = {e["msg_id"]: e["ts_ns"] for e in _named(pub_events, "published")
                 if measure_start <= e["ts_ns"] <= end}
    if not published:
        row.update(status="incomplete", status_reason="nothing published in the measured window")
        return row

    # --- rotations (publisher's first use of a new epoch) and post-rotation windows -------
    first_use = {}
    for e in _named(pub_events, "key_update"):
        if (_epoch_of(e.get("kid")) or 0) > 0 and in_window(e["ts_ns"]):
            first_use.setdefault(e["kid"], e["ts_ns"])
    rotations = sorted((t, kid) for kid, t in first_use.items())
    rot_times = [t for t, _ in rotations]
    windows = [(a, min(a + int(POST_ROTATION_WINDOW_S * S), end,
                       rot_times[i + 1] if i + 1 < len(rot_times) else end))
               for i, a in enumerate(rot_times)]

    def post_rotation(t):
        return any(a <= t < b for a, b in windows)

    lat_all, lat_post, lost = [], [], 0
    for events in pool.values():
        accepted = {}
        for e in _named(events, "accepted"):
            if e["msg_id"] in published:
                accepted.setdefault(e["msg_id"], e["ts_ns"])
        lost += len(published) - len(accepted)
        for mid, t_acc in accepted.items():
            lat = (t_acc - published[mid]) / MS
            lat_all.append(lat)
            if post_rotation(published[mid]):
                lat_post.append(lat)
    row.update(lat_median_ms=_median(lat_all), lat_p95_ms=_p95(lat_all),
               lat_post_rot_median_ms=_median(lat_post), lat_post_rot_p95_ms=_p95(lat_post),
               msgs_measured=len(lat_all), msgs_post_rot=len(lat_post), lost=lost,
               rotations=len(rotations))

    # --- distribution lag ------------------------------------------------------------------
    lags, partial = [], 0
    for t_pub, kid in rotations:
        held = []
        for events in pool.values():
            ts = [e["ts_ns"] for e in events if e.get("event") in ("key_update", "key_received")
                  and e.get("kid") == kid]
            if ts:
                held.append(min(ts))
        if len(held) == len(pool):
            lags.append((max(held) - t_pub) / MS)
        else:
            partial += 1
    row["distribution_lag_ms"] = _median(lags)
    row["rotations_not_fully_distributed"] = partial

    # --- key generation / encapsulation costs (measured window, epochs > 0) ---------------
    service = run.events.get(KEY_SERVICE_LOG.get(approach, ""), [])

    def ops(events, op):
        out = []
        for e in _named(events, "crypto_op"):
            if e.get("op") == op and in_window(e["ts_ns"]):
                epoch = e.get("epoch")
                if epoch is None or epoch > 0:
                    out.append(e)
        return out

    dek = [e["duration_ns"] / MS for e in ops(service, "dek_gen")]
    wraps_by_epoch = defaultdict(float)
    for e in ops(service, "wrap"):
        wraps_by_epoch[e.get("epoch")] += e["duration_ns"] / MS
    encap = [e["duration_ns"] / MS for e in ops(pub_events, "abe_encap")]
    decap = [e["duration_ns"] / MS for ev in pool.values() for e in ops(ev, "abe_decap")
             if e.get("outcome", "ok") == "ok"]
    kas_req = [e["duration_ns"] / MS for e in _named(service, "kas_request")
               if e.get("decision") == "granted" and in_window(e["ts_ns"])]
    row.update(dek_gen_ms=_median(dek), wrap_per_rotation_ms=_median(list(wraps_by_epoch.values())),
               encap_ms=_median(encap), decap_ms=_median(decap), kas_request_ms=_median(kas_req))
    row["keygen_cost_ms"] = {
        "gk": (row["dek_gen_ms"] or 0) + (row["wrap_per_rotation_ms"] or 0) if dek else None,
        "kas": row["dek_gen_ms"],
        "abe": row["encap_ms"],
    }.get(approach)

    # --- key-update overhead ---------------------------------------------------------------
    ctrl_in = [e for events in run.events.values() for e in _named(events, "ctrl_bytes")
               if e.get("direction") == "in" and in_window(e["ts_ns"])]
    if rotations:
        row["ctrl_bytes_per_rotation"] = sum(e["bytes"] for e in ctrl_in) / len(rotations)
        row["ctrl_msgs_per_rotation"] = len(ctrl_in) / len(rotations)
    else:
        row["ctrl_bytes_per_rotation"] = row["ctrl_msgs_per_rotation"] = None

    # --- E1 --------------------------------------------------------------------------------
    if cfg.get("experiment") == "E1":
        e1, problem = _e1(run, approach, pub_events, pool, service, end)
        row.update(e1)
        if problem:
            row.update(status="incomplete", status_reason=problem)
            return row

    # --- resources -------------------------------------------------------------------------
    n = max(1, int(cfg.get("n_subscribers") or 1))
    by_container = defaultdict(list)
    for r in run.resources:
        if in_window(r["ts_ns"]):
            by_container[r["container"]].append(r)
    for container, samples in by_container.items():
        div = n if container == "sub-authorized" else 1
        key = container.replace("-", "_")
        row[f"cpu_{key}_pct"] = statistics.mean(s["cpu_pct"] for s in samples) / div
        row[f"mem_{key}_mb"] = max(s["mem_bytes"] for s in samples) / 2**20 / div

    # --- S ---------------------------------------------------------------------------------
    status, reason = "ok", ""
    if cfg.get("experiment") == "S":
        fails = [r["test"] for r in run.security if r.get("pass") == "fail"]
        row["security_pass"] = not fails
        row["security_fail_tests"] = ",".join(fails)
        if fails:
            status, reason = "failed", "security: " + ",".join(fails)
    row.update(status=status, status_reason=reason)
    return row


def _first_per_member(pool, pred) -> list[int] | None:
    """First matching timestamp per pool member; None unless every member has one."""
    firsts = []
    for events in pool.values():
        ts = [e["ts_ns"] for e in events if pred(e)]
        if not ts:
            return None
        firsts.append(min(ts))
    return firsts


def _e1(run: Run, approach, pub_events, pool, service, end) -> tuple[dict, str | None]:
    revoked = _named(run.events.get("registry", []), "revoked")
    if not revoked:
        return {}, "no revoked event"
    t_rev = revoked[0]["ts_ns"]
    rev_log = run.events.get(REVOKED_LOG)
    published_all = {e["msg_id"]: e["ts_ns"] for e in _named(pub_events, "published")}
    acc = [published_all[e["msg_id"]] for e in _named(rev_log or [], "accepted") if e["msg_id"] in published_all]
    if rev_log is None or not [t for t in acc if t <= t_rev]:
        return {"revoked_ts_ns": t_rev}, "sub-revoked log missing or it accepted nothing before revocation"
    last = max(acc)
    out = {"revoked_ts_ns": t_rev,
           "exposure_s": max(0.0, (last - t_rev) / S),
           "exposure_msgs": sum(1 for t in acc if t > t_rev),
           "exposure_censored": last >= end - int(CENSOR_MARGIN_S * S)}
    reasons = Counter(e["reason"] for e in _named(rev_log, "rejected") if e["ts_ns"] > t_rev)
    out["revoked_rejection_reason"] = reasons.most_common(1)[0][0] if reasons else None

    complete = None
    if approach == "gk":
        epochs = [e["epoch"] for e in _named(service, "rotation_started") if e.get("reason") == "revocation"]
        if epochs:
            is_new = lambda e: e.get("event") == "key_update" and _epoch_of(e.get("kid")) == epochs[0]
            pub_ts = [e["ts_ns"] for e in pub_events if is_new(e)]
            members = _first_per_member(pool, is_new)
            if pub_ts and members:
                complete = max([min(pub_ts), *members])
    elif approach == "abe":
        mvs = [e["member_version"] for e in _named(service, "userkeys_issued") if e.get("reason") == "revocation"]
        if mvs:
            mv = mvs[0]
            pub_ts = [e["ts_ns"] for e in _named(pub_events, "key_update") if _mv_of(e.get("kid")) == mv]
            members = _first_per_member(pool, lambda e: e.get("event") == "key_update"
                                        and e.get("member_version") == mv)
            if pub_ts and members:
                complete = max([min(pub_ts), *members])
    elif approach == "kas":
        if run.config.get("kas_rotate_on_revoke"):
            epochs = [e["epoch"] for e in _named(service, "epoch_created") if e.get("reason") == "revocation"]
            ts = [e["ts_ns"] for e in _named(pub_events, "key_update")
                  if epochs and _epoch_of(e.get("kid")) == epochs[0]]
            complete = min(ts) if ts else None
        else:
            complete = t_rev
    out["revocation_complete_ms"] = (complete - t_rev) / MS if complete is not None else None
    stop = complete if complete is not None else t_rev + 5 * S
    out["revocation_crypto_ms"] = sum(e["duration_ns"] for e in _named(service, "crypto_op")
                                      if t_rev <= e["ts_ns"] <= stop) / MS
    out["revocation_ctrl_bytes"] = sum(e["bytes"] for ev in run.events.values()
                                       for e in _named(ev, "ctrl_bytes")
                                       if e.get("direction") == "in" and t_rev <= e["ts_ns"] <= stop)
    return out, None
