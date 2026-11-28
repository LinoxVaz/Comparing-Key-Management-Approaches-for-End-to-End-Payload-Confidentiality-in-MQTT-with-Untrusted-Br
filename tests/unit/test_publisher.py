"""Publisher scheduling and shutdown, with a fake MQTT client (no broker needed)."""
import json
import time
from types import SimpleNamespace

from clients.publisher import _publish_loop, _wait_for_acks
from common.config import RunConfig
from common.eventlog import EventLog
from common.pipeline import PlaintextSender


class FakeInfo:
    def __init__(self, connected=True):
        self.connected = connected

    def is_published(self):
        if not self.connected:
            raise RuntimeError("Message publish failed: The client is not currently connected.")
        return True

    def wait_for_publish(self, timeout=None):
        if not self.connected:
            raise RuntimeError("Message publish failed: The client is not currently connected.")


class FakeClient:
    def __init__(self, connected=True):
        self.connected = connected
        self.published = []

    def publish(self, topic, data, qos):
        self.published.append((topic, data, qos))
        return FakeInfo(self.connected)


def _events(log):
    log.flush()
    return [json.loads(l) for l in log.path.read_text(encoding="utf-8").splitlines()]


def test_late_start_skips_missed_deadlines_relative_to_t0(tmp_path):
    t0 = time.time_ns() - 1_000_000_000  # publisher reaches the loop 1 s after t0
    cfg = RunConfig(run_id="r1", approach="tls_only", experiment="E0", rate_hz=10,
                    duration_s=2, warmup_s=0.5, t0_ns=t0)
    log = EventLog(tmp_path / "p.jsonl", "r1", "publisher", "publisher")
    conn = SimpleNamespace(client=FakeClient())

    _publish_loop(cfg, conn, PlaintextSender(), log)
    finished_ns = time.time_ns()

    ev = _events(log)
    skipped = [e["seq"] for e in ev if e["event"] == "publish_skipped"]
    published = [e["seq"] for e in ev if e["event"] == "published"]
    assert 8 <= len(skipped) <= 11          # deadlines 0..~9 are > 1 period late
    assert skipped == list(range(len(skipped)))
    assert published == list(range(len(skipped), 20))
    assert finished_ns - (t0 + 2_000_000_000) < 300_000_000   # ends on the t0 schedule


def test_wait_for_acks_tolerates_messages_queued_while_disconnected():
    infos = [FakeInfo(connected=False), FakeInfo(connected=True)]
    assert _wait_for_acks(infos, budget_s=0.1) == 1


class FlakySender:
    """protect() has no key for the first five seqs (e.g. the group key arrives late)."""
    provider = None

    def protect(self, topic, seq, plaintext):
        from keyproviders.base import KeyUnavailable
        if seq < 5:
            raise KeyUnavailable("no key yet")
        return plaintext


def test_no_key_skips_instead_of_crashing(tmp_path):
    cfg = RunConfig(run_id="r1", approach="tls_only", experiment="E0", rate_hz=50,
                    duration_s=0.4, warmup_s=0.1, t0_ns=time.time_ns())
    log = EventLog(tmp_path / "p.jsonl", "r1", "publisher", "publisher")
    _publish_loop(cfg, SimpleNamespace(client=FakeClient()), FlakySender(), log)
    ev = _events(log)
    no_key = [e["seq"] for e in ev if e["event"] == "publish_skipped" and e.get("reason") == "no_key"]
    assert no_key == [0, 1, 2, 3, 4]
    assert [e["seq"] for e in ev if e["event"] == "published"] == list(range(5, 20))
