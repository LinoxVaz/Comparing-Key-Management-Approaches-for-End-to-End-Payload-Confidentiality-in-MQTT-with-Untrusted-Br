import json
import threading

from common.eventlog import EventLog

REQUIRED = {"ts_ns", "run_id", "container", "role", "event"}


def _lines(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]


def _log(tmp_path, **kw):
    return EventLog(tmp_path / "out.jsonl", run_id="r1", container="publisher", role="publisher", **kw)


def test_emit_does_not_touch_disk(tmp_path):
    log = _log(tmp_path)
    for i in range(3):
        log.emit("published", seq=i)
    assert not (tmp_path / "out.jsonl").exists()


def test_flush_writes_required_fields(tmp_path):
    log = _log(tmp_path)
    log.emit("published", seq=3, msg_id="m")
    log.flush()
    (rec,) = _lines(tmp_path / "out.jsonl")
    assert REQUIRED <= set(rec)
    assert rec["run_id"] == "r1" and rec["container"] == "publisher" and rec["role"] == "publisher"
    assert rec["event"] == "published" and rec["seq"] == 3 and isinstance(rec["ts_ns"], int)


def test_explicit_ts_ns_kept(tmp_path):
    log = _log(tmp_path)
    log.emit("accepted", ts_ns=42)
    log.flush()
    assert _lines(tmp_path / "out.jsonl")[0]["ts_ns"] == 42


def test_close_flushes_remaining(tmp_path):
    log = _log(tmp_path, flush_interval_s=60)
    log.start()
    log.emit("started")
    log.emit("stopped")
    log.close()
    assert [r["event"] for r in _lines(tmp_path / "out.jsonl")] == ["started", "stopped"]
    assert not log._thread.is_alive()


def test_concurrent_emit_and_flush_loses_nothing(tmp_path):
    log = _log(tmp_path)
    stop = threading.Event()

    def flusher():
        while not stop.is_set():
            log.flush()

    def producer(t):
        for i in range(5000):
            log.emit("x", t=t, i=i)

    f = threading.Thread(target=flusher)
    f.start()
    producers = [threading.Thread(target=producer, args=(t,)) for t in range(4)]
    for p in producers:
        p.start()
    for p in producers:
        p.join()
    stop.set()
    f.join()
    log.flush()

    keys = [(r["t"], r["i"]) for r in _lines(tmp_path / "out.jsonl")]
    assert len(keys) == 20000
    assert len(set(keys)) == 20000
