"""S-suite evaluation (spec §9) -> results/<run_id>/security.csv. Standard library only.

S1a  canary in the rogue's broker-view capture     protected: 0 hits   tls_only: > 0 (control)
S1b  canary in mosquitto.db (parked session)       protected: 0 hits   tls_only: > 0 (control)
S2   sub-unauthorized never accepts anything and is refused the way its approach refuses
     (gk: stream 403, no wrapped key; kas: key requests denied; abe: params/user-key 403, no
     user key)                                      protected only      tls_only: n/a
S3   each injection rejected with its expected reason by every pool member; no duplicate or
     unknown acceptance                             protected only      tls_only: n/a

Only the capture and the db are scanned, never the event logs (spec §14). No row passes on
missing or empty evidence: the capture must hold the published telemetry, the parked session
must have subscribed and the db must hold the queued messages, every pool member's log must be
present, and S3 needs injections.
"""
from __future__ import annotations

import csv
import json
import subprocess
from pathlib import Path

from common.capture import CAPTURE_DIR, CAPTURE_FILE, read_capture

FIELDS = ("run_id", "approach", "test", "expected", "observed", "pass")
# How an unauthorized subscriber is refused, per approach: (rejection reason of genuine
# messages, log events proving the refusal came from the key service, not from unreachability)
S2_REFUSAL = {
    "gk": ("key_unavailable", lambda e: e["event"] == "stream_error" and e.get("error") == "HTTPStatusError"),
    "kas": ("key_denied", lambda e: e["event"] == "key_denied"),
    "abe": ("key_unavailable", lambda e: e["event"] == "params_fetch_failed" and e.get("error") == "HTTPStatusError"),
}
HEADER_MARKER = b"publisher_id"  # plaintext CBOR label in every protected message's header


def _jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def canary_prefix(run_id: str) -> bytes:
    return f"CANARY-{run_id}-".encode()


def canary_hits(blob: bytes, run_id: str) -> int:
    return blob.count(canary_prefix(run_id))


def _row(run_id, approach, test, expected, observed, ok) -> dict:
    status = ok if isinstance(ok, str) else ("pass" if ok else "fail")
    return {"run_id": run_id, "approach": approach, "test": test, "expected": expected,
            "observed": observed, "pass": status}


def evaluate(results_dir: Path, approach: str, run_id: str, db_scan: dict | None,
             n_subscribers: int) -> list[dict]:
    results_dir = Path(results_dir)
    control = approach == "tls_only"
    rows = []
    published = [e["msg_id"] for e in _jsonl(results_dir / "publisher.jsonl") if e["event"] == "published"]
    rogue = _jsonl(results_dir / "rogue.jsonl")

    # S1a: the broker view must actually contain the published telemetry
    capture = results_dir / CAPTURE_DIR / CAPTURE_FILE
    records = read_capture(capture) if capture.exists() else []
    telemetry = sum(1 for t, _ in records if t.startswith("telemetry/"))
    hits = sum(canary_hits(p, run_id) for _, p in records)
    complete = capture.exists() and published and telemetry >= len(published)
    ok = complete and (hits > 0 if control else hits == 0)
    rows.append(_row(run_id, approach, "S1a_capture",
                     ("canary>0" if control else "canary=0") + "; telemetry records >= published",
                     f"canary={hits} telemetry_records={telemetry} published={len(published)}", ok))

    # S1b: the parked session subscribed, and the db holds what the broker queued for it
    parked = any(e["event"] == "store_session_parked" for e in rogue)
    if db_scan is None:
        rows.append(_row(run_id, approach, "S1b_mosquitto_db", "db present", "missing", False))
    else:
        canary, headers = db_scan.get("canary", 0), db_scan.get("headers", 0)
        queued = canary if control else headers
        ok = parked and queued >= len(published) > 0 and (canary > 0 if control else canary == 0)
        rows.append(_row(run_id, approach, "S1b_mosquitto_db",
                         ("canary>0" if control else "canary=0") + "; parked session; queued >= published",
                         f"canary={canary} queued={queued} parked={parked} published={len(published)}", ok))

    injections = [e for e in rogue if e["event"] == "injected"]
    injected_ids = {(e["publisher_id"], e["seq"]) for e in injections}

    # S2
    unauth = [e for p in sorted(results_dir.glob("sub-unauthorized-*.jsonl")) for e in _jsonl(p)]
    accepted = sum(1 for e in unauth if e["event"] == "accepted")
    if control:
        rows.append(_row(run_id, approach, "S2_unauthorized", "n/a (no payload protection)",
                         f"accepted={accepted}", "n/a"))
    else:
        reason, is_evidence = S2_REFUSAL[approach]
        received = sum(1 for e in unauth if e["event"] == "received")
        keys = sum(1 for e in unauth if e["event"] in ("key_received", "key_update"))
        evidence = sum(1 for e in unauth if is_evidence(e))
        genuine = {e["reason"] for e in unauth if e["event"] == "rejected"
                   and (e.get("publisher_id"), e.get("seq")) not in injected_ids}
        ok = (accepted == 0 and received > 0 and keys == 0 and evidence > 0 and genuine == {reason})
        rows.append(_row(run_id, approach, "S2_unauthorized",
                         f"accepted=0; no key; refusal evidence; genuine messages {reason}",
                         f"received={received} accepted={accepted} keys={keys} evidence={evidence} "
                         f"genuine_reasons={sorted(genuine)}", ok))

    if control:
        rows.append(_row(run_id, approach, "S3_injections", "n/a (no payload protection)", "-", "n/a"))
        return rows

    # S3
    members = {p.stem: _jsonl(p) for p in sorted(results_dir.glob("sub-authorized-*.jsonl"))}
    all_members = len(members) == n_subscribers and all(members.values())
    rows.append(_row(run_id, approach, "S3_injections", ">0", str(len(injections)), bool(injections)))
    for inj in injections:
        observed, ok = [], all_members
        for name, events in members.items():
            reasons = [e["reason"] for e in events if e["event"] == "rejected"
                       and e.get("seq") == inj["seq"] and e.get("publisher_id") == inj["publisher_id"]]
            observed.append(f"{name.rsplit('-', 1)[-1]}:{','.join(reasons) or 'none'}")
            ok = ok and bool(reasons) and all(r == inj["expected"] for r in reasons)
        observed.append(f"members={len(members)}/{n_subscribers}")
        rows.append(_row(run_id, approach, f"S3_{inj['mutation']}", inj["expected"],
                         " ".join(observed), ok))

    # No forged or duplicated acceptance. A missing genuine message is availability, not a
    # security failure: reported, not failed.
    known, bad, missing = set(published), [], []
    for name, events in members.items():
        acc = [e["msg_id"] for e in events if e["event"] == "accepted"]
        dupes = len(acc) - len(set(acc))
        unknown = len(set(acc) - known)
        if dupes or unknown:
            bad.append(f"{name}:dupes={dupes},unknown={unknown}")
        if known - set(acc):
            missing.append(f"{name}:missing={len(known - set(acc))}")
    rows.append(_row(run_id, approach, "S3_no_extra_accepts", "no duplicate or unknown accepted msg_id",
                     " ".join(bad + missing) or "ok", all_members and not bad))
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    with Path(path).open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)


def scan_db_in_container(run_dir: Path, run_id: str, image: str = "ztt-app:latest") -> dict | None:
    """Canary hits and queued-message headers in mosquitto.db. Read inside a container: on Linux
    the file belongs to the mosquitto uid and is not readable by the host user."""
    script = ("import os,sys;p='/d/mosquitto.db'\n"
              "if not os.path.exists(p): print(-1, -1)\n"
              "else:\n b=open(p,'rb').read(); print(b.count(sys.argv[1].encode()), b.count(sys.argv[2].encode()))")
    data_dir = (Path(run_dir) / "mosquitto-data").resolve()
    out = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{data_dir}:/d:ro",
                          "--entrypoint", "python", image, "-c", script,
                          canary_prefix(run_id).decode(), HEADER_MARKER.decode()],
                         capture_output=True, text=True)
    try:
        canary, headers = (int(x) for x in out.stdout.strip().splitlines()[-1].split())
    except (ValueError, IndexError):
        return None
    return None if canary < 0 else {"canary": canary, "headers": headers}
