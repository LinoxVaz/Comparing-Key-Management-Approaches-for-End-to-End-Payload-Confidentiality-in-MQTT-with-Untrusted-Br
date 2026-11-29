"""S-suite evaluation from synthetic run directories (no Docker)."""
import csv
import json

from common.capture import write_capture
from controller.security import evaluate, write_csv

RUN = "s-gk-x"
CANARY = f"CANARY-{RUN}-7".encode()
MUTS = {"ct_bitflip": "bad_signature", "replay": "replay", "resigned_rogue": "unknown_publisher"}
N_PUB = 20
UNAUTH_EVIDENCE = {
    "gk": ("key_unavailable", [{"event": "stream_error", "error": "HTTPStatusError"}]),
    "kas": ("key_denied", [{"event": "key_denied", "kid": "k"}]),
    "abe": ("key_unavailable", [{"event": "params_fetch_failed", "error": "HTTPStatusError"}]),
}


def _jsonl(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def _make(tmp_path, approach="gk", canary_in_capture=False, injections=True, wrong_reason=None,
          unauth_accepts=0, canary_in_log=False, members=2, capture_records=N_PUB, parked=True):
    r = tmp_path / RUN
    r.mkdir(parents=True)
    published = [f"m{i}" for i in range(N_PUB)]
    _jsonl(r / "publisher.jsonl", [{"event": "published", "msg_id": m, "seq": i} for i, m in enumerate(published)])
    inj = [{"event": "injected", "mutation": name, "publisher_id": "rogue" if name == "resigned_rogue" else "publisher",
            "seq": 100 + k, "expected": exp, "topic": "telemetry/s0"} for k, (name, exp) in enumerate(MUTS.items())]
    rogue = [{"event": "store_session_parked" if parked else "store_session_failed"}]
    _jsonl(r / "rogue.jsonl", rogue + (inj if injections else [{"event": "injection_skipped"}]))
    for m in range(members):
        ev = [{"event": "received"}] + [{"event": "accepted", "msg_id": x} for x in published]
        if approach != "tls_only":
            for e in inj:
                reason = wrong_reason if (wrong_reason and e["mutation"] == "ct_bitflip") else e["expected"]
                ev.append({"event": "rejected", "reason": reason, "seq": e["seq"], "publisher_id": e["publisher_id"]})
        if canary_in_log:
            ev.append({"event": "oops", "data": CANARY.decode()})
        _jsonl(r / f"sub-authorized-sub-authorized-{m}.jsonl", ev)
    reason, evidence = UNAUTH_EVIDENCE.get(approach, ("key_unavailable", []))
    unauth = [{"event": "received"}] * 5 + evidence + [
        {"event": "rejected", "reason": reason, "seq": i, "publisher_id": "publisher"} for i in range(5)]
    unauth += [{"event": "accepted", "msg_id": "m0"}] * unauth_accepts
    _jsonl(r / "sub-unauthorized-sub-unauthorized.jsonl", unauth)
    payload = (b"xx" + CANARY + b"yy") if canary_in_capture else b"\x00ciphertext"
    write_capture(r / "capture" / "broker-view.bin", [("telemetry/s0", payload)] * capture_records)
    return r


def _db(canary=0, headers=N_PUB + 5):
    return {"canary": canary, "headers": headers}


def _ev(r, approach="gk", db=None, n=2):
    return evaluate(r, approach, RUN, _db() if db is None else db, n_subscribers=n)


def _rows(rows):
    return {row["test"]: row for row in rows}


def test_protected_all_pass(tmp_path):
    for approach in ("gk", "kas", "abe"):
        rows = _ev(_make(tmp_path / approach, approach=approach), approach)
        assert rows and all(r["pass"] == "pass" for r in rows), (approach, rows)
    rows = _rows(rows)
    assert {"S1a_capture", "S1b_mosquitto_db", "S2_unauthorized", "S3_no_extra_accepts"} <= set(rows)
    assert {f"S3_{m}" for m in MUTS} <= set(rows)


def test_tls_only_positive_control(tmp_path):
    rows = _rows(_ev(_make(tmp_path, approach="tls_only", canary_in_capture=True, injections=False),
                     "tls_only", db=_db(canary=N_PUB)))
    assert rows["S1a_capture"]["pass"] == "pass" and rows["S1b_mosquitto_db"]["pass"] == "pass"
    assert rows["S2_unauthorized"]["pass"] == "n/a" and rows["S3_injections"]["pass"] == "n/a"


def test_scan_ignores_logs(tmp_path):
    assert _rows(_ev(_make(tmp_path, canary_in_log=True)))["S1a_capture"]["pass"] == "pass"
    tls = _rows(_ev(_make(tmp_path / "t", approach="tls_only", canary_in_log=True, injections=False),
                    "tls_only", db=_db(canary=N_PUB)))
    assert tls["S1a_capture"]["pass"] == "fail"


def test_empty_capture_fails_s1a(tmp_path):
    assert _rows(_ev(_make(tmp_path, capture_records=0)))["S1a_capture"]["pass"] == "fail"
    assert _rows(_ev(_make(tmp_path / "p", capture_records=N_PUB // 2)))["S1a_capture"]["pass"] == "fail"


def test_missing_db_fails_s1b(tmp_path):
    assert _rows(evaluate(_make(tmp_path), "gk", RUN, None, n_subscribers=2))["S1b_mosquitto_db"]["pass"] == "fail"


def test_unparked_session_fails_s1b(tmp_path):
    assert _rows(_ev(_make(tmp_path, parked=False)))["S1b_mosquitto_db"]["pass"] == "fail"


def test_db_without_queued_messages_fails_s1b(tmp_path):
    assert _rows(_ev(_make(tmp_path), db=_db(headers=0)))["S1b_mosquitto_db"]["pass"] == "fail"


def test_canary_in_db_fails_s1b_for_protected(tmp_path):
    assert _rows(_ev(_make(tmp_path, approach="kas"), "kas", db=_db(canary=1)))["S1b_mosquitto_db"]["pass"] == "fail"


def test_no_injections_fails_s3(tmp_path):
    assert _rows(_ev(_make(tmp_path, injections=False)))["S3_injections"]["pass"] == "fail"


def test_missing_member_log_fails_s3(tmp_path):
    rows = _rows(_ev(_make(tmp_path, members=1), n=2))
    assert rows["S3_ct_bitflip"]["pass"] == "fail" and rows["S3_no_extra_accepts"]["pass"] == "fail"


def test_s2_fails_on_any_accept(tmp_path):
    assert _rows(_ev(_make(tmp_path, unauth_accepts=1)))["S2_unauthorized"]["pass"] == "fail"


def test_s2_requires_approach_specific_refusal(tmp_path):
    r = _make(tmp_path, approach="gk")  # gk evidence (stream 403, key_unavailable) ...
    assert _rows(_ev(r, "kas"))["S2_unauthorized"]["pass"] == "fail"  # ... is not a KAS denial
    r2 = _make(tmp_path / "x", approach="gk")
    _jsonl(r2 / "sub-unauthorized-sub-unauthorized.jsonl",
           [{"event": "received"}, {"event": "rejected", "reason": "key_unavailable", "seq": 1, "publisher_id": "publisher"}])
    assert _rows(_ev(r2, "gk"))["S2_unauthorized"]["pass"] == "fail"  # no 403 evidence: unreachable, not refused


def test_s2_fails_if_a_key_was_ever_received(tmp_path):
    r = _make(tmp_path, approach="kas")
    with (r / "sub-unauthorized-sub-unauthorized.jsonl").open("a") as fh:
        fh.write(json.dumps({"event": "key_received", "kid": "k"}) + "\n")
    assert _rows(_ev(r, "kas"))["S2_unauthorized"]["pass"] == "fail"


def test_s2_allows_injection_rejections_but_not_on_genuine_messages(tmp_path):
    r = _make(tmp_path, approach="kas")
    path = r / "sub-unauthorized-sub-unauthorized.jsonl"
    base = path.read_text()
    path.write_text(base + json.dumps({"event": "rejected", "reason": "bad_signature", "seq": 100,
                                       "publisher_id": "publisher"}) + "\n")
    assert _rows(_ev(r, "kas"))["S2_unauthorized"]["pass"] == "pass"
    path.write_text(base + json.dumps({"event": "rejected", "reason": "replay", "seq": 50,
                                       "publisher_id": "publisher"}) + "\n")
    assert _rows(_ev(r, "kas"))["S2_unauthorized"]["pass"] == "fail"


def test_wrong_reason_fails_row(tmp_path):
    rows = _rows(_ev(_make(tmp_path, wrong_reason="replay")))
    assert rows["S3_ct_bitflip"]["pass"] == "fail" and rows["S3_replay"]["pass"] == "pass"


def test_lost_message_is_not_a_security_failure_but_duplicates_are(tmp_path):
    r = _make(tmp_path)
    p = r / "sub-authorized-sub-authorized-0.jsonl"
    lines = p.read_text().splitlines()
    p.write_text("\n".join(l for l in lines if '"msg_id": "m3"' not in l) + "\n")
    row = _rows(_ev(r))["S3_no_extra_accepts"]
    assert row["pass"] == "pass" and "missing" in row["observed"]
    p.write_text(p.read_text() + json.dumps({"event": "accepted", "msg_id": "m4"}) + "\n")
    assert _rows(_ev(r))["S3_no_extra_accepts"]["pass"] == "fail"


def test_write_csv(tmp_path):
    rows = _ev(_make(tmp_path))
    write_csv(rows, tmp_path / "security.csv")
    with (tmp_path / "security.csv").open(newline="") as fh:
        got = list(csv.DictReader(fh))
    assert [r["test"] for r in got] == [r["test"] for r in rows]
    assert set(got[0]) == {"run_id", "approach", "test", "expected", "observed", "pass"}
