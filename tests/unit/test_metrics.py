import pytest

from analysis.metrics import load_run, run_metrics
from tests.unit.run_fixture import MS, RunBuilder


def _gk_e0(tmp_path, **kw):
    b = RunBuilder(tmp_path, "r-gk", approach="gk", **kw)
    # rotations at 8 s and 16 s (publisher key_update; members hold via push)
    for epoch, at in ((1, 8.0), (2, 16.0)):
        kid = f"gk:telemetry/s0:{epoch}:0"
        b.ev("gk-server", "rotation_started", at - 0.01, epoch=epoch, reason="periodic")
        b.ev("gk-server", "crypto_op", at - 0.01, op="dek_gen", duration_ns=1000, bytes=32)
        for i in range(3):
            b.ev("gk-server", "crypto_op", at - 0.009, op="wrap", duration_ns=100_000, bytes=92, epoch=epoch)
        b.ev("publisher", "key_update", at, kid=kid, epoch=epoch)
        b.ev(b.member(0), "key_update", at + 0.002, kid=kid, epoch=epoch)
        b.ev(b.member(1), "key_update", at + 0.005, kid=kid, epoch=epoch)
        b.ev(b.member(0), "ctrl_bytes", at + 0.002, direction="in", bytes=150, path="/keys/stream")
        b.ev(b.member(1), "ctrl_bytes", at + 0.005, direction="in", bytes=150, path="/keys/stream")
    return b


def test_e0_latency_and_post_rotation_window(tmp_path):
    b = _gk_e0(tmp_path)
    # warm-up 2 s: seq 0 at 1.0 s excluded
    b.publish(0, 1.0, {0: 99, 1: 99})
    lat = {3.0: 2, 4.0: 4, 8.5: 10, 9.5: 20, 12.0: 6, 16.2: 30}
    for seq, (at, ms) in enumerate(lat.items(), start=1):
        b.publish(seq, at, {0: ms, 1: ms})
    m = run_metrics(load_run(b.write()))
    assert m["status"] == "ok"
    assert m["msgs_measured"] == 12  # 6 messages x 2 members, warm-up excluded
    assert m["lat_median_ms"] == pytest.approx(8.0)
    assert m["lat_post_rot_median_ms"] == pytest.approx(20.0)  # 8.5, 9.5 (<10 s) and 16.2 -> 10, 20, 30
    assert m["rotations"] == 2


def test_warmup_excluded_and_losses_counted(tmp_path):
    b = _gk_e0(tmp_path)
    b.publish(0, 0.5, {})                      # warm-up, never accepted: not counted
    b.publish(1, 3.0, {0: 5, 1: 5})
    b.publish(2, 4.0, {0: 5})                  # member 1 lost it
    b.publish(3, 5.0, {})                      # both lost
    m = run_metrics(load_run(b.write()))
    assert m["lost"] == 3 and m["msgs_measured"] == 3


def test_slow_start_moves_window_to_first_key_and_reports_early_losses(tmp_path):
    b = RunBuilder(tmp_path, "r", approach="gk", warmup_s=2)
    kid0 = "gk:telemetry/s0:0:0"
    b.ev("publisher", "key_update", 3.0, kid=kid0, epoch=0)      # epoch 0 after warm-up
    b.ev(b.member(0), "key_update", 3.5, kid=kid0, epoch=0)
    b.ev(b.member(1), "key_update", 4.0, kid=kid0, epoch=0)      # pool ready at 4.0
    b.publish(1, 3.1, {})                                         # before ready: lost by both
    b.publish(2, 3.6, {0: 5})                                     # before ready: lost by member 1
    b.publish(3, 4.5, {0: 5, 1: 5})
    b.publish(4, 5.0, {0: 5})                                     # after ready: a real loss
    m = run_metrics(load_run(b.write()))
    assert m["ready_delay_s"] == pytest.approx(2.0)
    assert m["lost_before_ready"] == 3
    assert m["lost"] == 1 and m["msgs_measured"] == 3


def test_post_rotation_windows_do_not_double_count(tmp_path):
    b = RunBuilder(tmp_path, "r", approach="gk", duration_s=10)
    for epoch, at in ((1, 4.0), (2, 5.0), (3, 9.5)):
        b.ev("publisher", "key_update", at, kid=f"gk:telemetry/s0:{epoch}:0", epoch=epoch)
    b.publish(1, 4.5, {0: 10, 1: 10})   # window of rotation 1 only (cut at 5.0)
    b.publish(2, 5.5, {0: 20, 1: 20})   # rotation 2
    b.publish(3, 9.8, {0: 30, 1: 30})   # rotation 3, window cut at run end (10 s)
    b.publish(4, 3.0, {0: 1, 1: 1})     # before any rotation
    m = run_metrics(load_run(b.write()))
    assert m["msgs_post_rot"] == 6 and m["lat_post_rot_median_ms"] == pytest.approx(20.0)


def test_distribution_lag_push_and_on_demand(tmp_path):
    g = _gk_e0(tmp_path)
    g.publish(1, 3.0, {0: 5, 1: 5})
    m = run_metrics(load_run(g.write()))
    assert m["distribution_lag_ms"] == pytest.approx(5.0)
    assert m["wrap_per_rotation_ms"] == pytest.approx(0.3)
    assert m["ctrl_bytes_per_rotation"] == pytest.approx(300)

    b = RunBuilder(tmp_path / "k", "r-kas", approach="kas")
    kid = "kas:telemetry/s0:1:0"
    b.ev("publisher", "key_update", 8.0, kid=kid, epoch=1)
    b.ev(b.member(0), "key_received", 8.03, kid=kid, duration_ns=8 * MS)
    b.ev(b.member(1), "key_received", 8.05, kid=kid, duration_ns=9 * MS)
    b.ev("kas", "kas_request", 8.02, decision="granted", duration_ns=3 * MS, subject="x", kid=kid)
    b.publish(1, 8.1, {0: 5, 1: 5}, kid=kid)
    m = run_metrics(load_run(b.write()))
    assert m["distribution_lag_ms"] == pytest.approx(50.0) and m["kas_request_ms"] == pytest.approx(3.0)


def test_e1_exposure_and_revocation_cost(tmp_path):
    b = _gk_e0(tmp_path, experiment="E1")
    b.ev("registry", "revoked", 10.0, subject="sub-revoked", notification_id="0:sub-revoked")
    for seq, at in enumerate([9.0, 9.5, 10.3, 10.7], start=1):
        mid = b.publish(seq, at, {0: 5, 1: 5})
        b.ev("sub-revoked-sub-revoked", "accepted", at + 0.005, msg_id=mid, seq=seq, kid="gk:telemetry/s0:1:0")
    b.ev("sub-revoked-sub-revoked", "rejected", 11.0, reason="key_unavailable", seq=9)
    b.ev("gk-server", "rotation_started", 10.001, epoch=3, reason="revocation")
    b.ev("gk-server", "crypto_op", 10.002, op="wrap", duration_ns=200_000, bytes=92, epoch=3)
    kid3 = "gk:telemetry/s0:3:0"
    b.ev("publisher", "key_update", 10.004, kid=kid3, epoch=3)
    b.ev(b.member(0), "key_update", 10.006, kid=kid3, epoch=3)
    b.ev(b.member(1), "key_update", 10.008, kid=kid3, epoch=3)
    m = run_metrics(load_run(b.write()))
    assert m["exposure_s"] == pytest.approx(0.7)
    assert m["exposure_msgs"] == 2
    assert m["revocation_complete_ms"] == pytest.approx(8.0)
    assert m["revocation_crypto_ms"] == pytest.approx(0.2)
    assert m["revoked_rejection_reason"] == "key_unavailable"


def test_resources_divided_by_n_for_pool(tmp_path):
    b = _gk_e0(tmp_path, n=5)
    b.publish(1, 3.0, {i: 5 for i in range(5)})
    for at in (3, 4, 5):
        b.resource("sub-authorized", at, 50.0, 100 * 2**20).resource("gk-server", at, 4.0, 40 * 2**20)
    b.resource("sub-authorized", 1.0, 999.0, 1)  # warm-up sample ignored
    m = run_metrics(load_run(b.write()))
    assert m["cpu_sub_authorized_pct"] == pytest.approx(10.0)
    assert m["mem_sub_authorized_mb"] == pytest.approx(20.0)
    assert m["cpu_gk_server_pct"] == pytest.approx(4.0)


def test_incomplete_run_is_marked_not_dropped(tmp_path):
    b = _gk_e0(tmp_path)
    b.publish(1, 3.0, {0: 5, 1: 5})
    d = b.write()
    (d / "publisher.jsonl").unlink()
    m = run_metrics(load_run(d))
    assert m["status"] == "incomplete" and "publisher" in m["status_reason"]
    assert m["run_id"] == "r-gk"


def test_security_failed_run(tmp_path):
    b = RunBuilder(tmp_path, "r-s", approach="kas", experiment="S")
    b.publish(1, 3.0, {0: 5, 1: 5}, kid="kas:telemetry/s0:0:0")
    b.security([("S1a_capture", "pass"), ("S3_replay", "fail")])
    m = run_metrics(load_run(b.write()))
    assert m["status"] == "failed" and m["security_fail_tests"] == "S3_replay"
    b2 = RunBuilder(tmp_path / "x", "r-s2", approach="kas", experiment="S")
    b2.publish(1, 3.0, {0: 5, 1: 5})
    assert run_metrics(load_run(b2.write()))["status"] == "incomplete"


# ---------------------------------------------------------------------------
# P7 review: damaged runs are never "ok"; costs exclude warm-up / epoch 0
# ---------------------------------------------------------------------------
def _ok_run(tmp_path, **kw):
    b = _gk_e0(tmp_path, **kw)
    b.publish(1, 3.0, {0: 5, 1: 5})
    return b


def test_missing_completion_marker_incomplete(tmp_path):
    m = run_metrics(load_run(_ok_run(tmp_path).write(complete=False)))
    assert m["status"] == "incomplete" and "result.json" in m["status_reason"]


def test_nonzero_exit_incomplete(tmp_path):
    d = _ok_run(tmp_path).write(exit_codes={"publisher": 0, "sub-authorized": 137})
    m = run_metrics(load_run(d))
    assert m["status"] == "incomplete" and "exit" in m["status_reason"]


def test_pool_log_count_must_match_n(tmp_path):
    d = _ok_run(tmp_path).write()
    (d / "sub-authorized-sub-authorized-1.jsonl").unlink()
    m = run_metrics(load_run(d))
    assert m["status"] == "incomplete" and "1/2" in m["status_reason"]


def test_truncated_log_without_stopped_incomplete(tmp_path):
    d = _ok_run(tmp_path).write()
    lines = (d / "publisher.jsonl").read_text().splitlines()
    (d / "publisher.jsonl").write_text("\n".join(l for l in lines if '"stopped"' not in l) + "\n")
    m = run_metrics(load_run(d))
    assert m["status"] == "incomplete" and "publisher" in m["status_reason"]


def test_nothing_published_in_window_incomplete(tmp_path):
    b = _gk_e0(tmp_path)
    b.publish(0, 1.0, {0: 5, 1: 5})  # only in warm-up
    m = run_metrics(load_run(b.write()))
    assert m["status"] == "incomplete" and "published" in m["status_reason"]


def test_e1_missing_or_empty_revoked_log_incomplete(tmp_path):
    b = _ok_run(tmp_path, experiment="E1")
    b.ev("registry", "revoked", 10.0, subject="sub-revoked")
    d = b.write()
    (d / "sub-revoked-sub-revoked.jsonl").unlink()
    assert run_metrics(load_run(d))["status"] == "incomplete"
    b2 = _ok_run(tmp_path / "x", experiment="E1")
    b2.ev("registry", "revoked", 10.0, subject="sub-revoked")
    m = run_metrics(load_run(b2.write()))   # sub-revoked never accepted anything before revocation
    assert m["status"] == "incomplete" and "sub-revoked" in m["status_reason"]


def test_key_costs_exclude_warmup_and_epoch0(tmp_path):
    b = _ok_run(tmp_path)
    b.ev("gk-server", "crypto_op", 0.5, op="dek_gen", duration_ns=900_000, bytes=32)
    for _ in range(3):  # cold epoch 0, before t0 / in warm-up
        b.ev("gk-server", "crypto_op", -1.0, op="wrap", duration_ns=1_100_000, bytes=92, epoch=0)
    m = run_metrics(load_run(b.write()))
    assert m["wrap_per_rotation_ms"] == pytest.approx(0.3) and m["dek_gen_ms"] == pytest.approx(0.001)


def test_gk_revocation_completion_requires_all_members_first_update(tmp_path):
    b = _ok_run(tmp_path, experiment="E1")
    b.ev("registry", "revoked", 10.0, subject="sub-revoked")
    b.ev("sub-revoked-sub-revoked", "accepted", 3.01, msg_id="m1", seq=1)
    b.ev("gk-server", "rotation_started", 10.001, epoch=3, reason="revocation")
    kid3 = "gk:telemetry/s0:3:0"
    b.ev("publisher", "key_update", 10.004, kid=kid3, epoch=3)
    b.ev(b.member(0), "key_update", 10.006, kid=kid3, epoch=3)
    b.ev(b.member(0), "key_update", 14.0, kid=kid3, epoch=3)   # re-push after a reconnect
    m = run_metrics(load_run(b.write()))
    assert m["revocation_complete_ms"] is None                 # member 1 never held it
    b.ev(b.member(1), "key_update", 10.008, kid=kid3, epoch=3)
    d2 = RunBuilder(tmp_path / "y", "r2")  # noqa: F841 (fresh dir for the second write)
    b.dir = tmp_path / "y2"
    b.dir.mkdir()
    assert run_metrics(load_run(b.write()))["revocation_complete_ms"] == pytest.approx(8.0)


def test_rotations_without_full_distribution_counted(tmp_path):
    b = _ok_run(tmp_path)
    kid = "gk:telemetry/s0:3:0"
    b.ev("publisher", "key_update", 18.0, kid=kid, epoch=3)
    b.ev(b.member(0), "key_update", 18.001, kid=kid, epoch=3)  # member 1 never held epoch 3
    m = run_metrics(load_run(b.write()))
    assert m["rotations_not_fully_distributed"] == 1


def test_exposure_censored_by_run_end_flagged(tmp_path):
    b = _ok_run(tmp_path, experiment="E1")
    b.ev("registry", "revoked", 10.0, subject="sub-revoked")
    for seq, at in ((1, 3.0), (2, 19.8)):
        b.ev("sub-revoked-sub-revoked", "accepted", at + 0.005, msg_id=f"m{seq}", seq=seq)
    b.publish(2, 19.8, {0: 5, 1: 5})
    m = run_metrics(load_run(b.write()))
    assert m["exposure_censored"] is True
