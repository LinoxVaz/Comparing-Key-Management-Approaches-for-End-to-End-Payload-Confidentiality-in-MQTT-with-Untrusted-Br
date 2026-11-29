"""The pool hands messages from paho's network thread to the asyncio loop."""
import asyncio
import json
import threading
from types import SimpleNamespace

from clients.subscriber import LogicalSubscriber
from common.config import RunConfig
from common.telemetry import build_payload, msg_id_for


class FakeConn:
    def __init__(self, client_id, identity_dir, on_connect_extra=None, on_event=None):
        self.client = SimpleNamespace(on_message=None)
        self.connected = threading.Event()
        self.subscribed = threading.Event()

    def start(self):
        self.connected.set()
        self.subscribed.set()

    def stop(self):
        pass


def test_message_from_network_thread_is_accepted(tmp_path):
    cfg = RunConfig(run_id="r1", approach="tls_only", experiment="E0")
    sub = LogicalSubscriber(cfg, "sub-authorized", "sub-authorized-0", tmp_path / "id", tmp_path,
                            conn_factory=FakeConn)

    async def scenario():
        sub.bind(asyncio.get_running_loop())
        await sub.start()
        msg = SimpleNamespace(topic="telemetry/s0", payload=build_payload("r1", 1, 4, 256))
        t = threading.Thread(target=sub._on_message, args=(None, None, msg))
        t.start()
        t.join()
        await asyncio.sleep(0.05)
        await sub.stop()

    asyncio.run(scenario())
    events = [json.loads(l) for l in (tmp_path / "sub-authorized-sub-authorized-0.jsonl").read_text().splitlines()]
    names = [e["event"] for e in events]
    assert names.count("received") == 1
    (acc,) = [e for e in events if e["event"] == "accepted"]
    assert acc["msg_id"] == msg_id_for(1, 4) and acc["seq"] == 4
    assert names[-1] == "stopped"


class LateDeliveryConn(FakeConn):
    """paho hands one last message to the loop while the connection is being stopped."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.on_stop = None

    def stop(self):
        t = threading.Thread(target=self.on_stop)
        t.start()
        t.join()


def test_message_handed_off_during_stop_still_gets_a_result(tmp_path):
    cfg = RunConfig(run_id="r1", approach="tls_only", experiment="E0")
    sub = LogicalSubscriber(cfg, "sub-authorized", "sub-authorized-0", tmp_path / "id", tmp_path,
                            conn_factory=LateDeliveryConn)
    msg = SimpleNamespace(topic="telemetry/s0", payload=build_payload("r1", 1, 9, 256))
    sub.conn.on_stop = lambda: sub._on_message(None, None, msg)

    async def scenario():
        sub.bind(asyncio.get_running_loop())
        await sub.start()
        await sub.stop()

    asyncio.run(scenario())
    names = [json.loads(l)["event"] for l in (tmp_path / "sub-authorized-sub-authorized-0.jsonl").read_text().splitlines()]
    assert names.count("received") == 1 and names.count("accepted") == 1
    assert names[-1] == "stopped"


def test_key_topic_messages_never_enter_telemetry_pipeline(tmp_path):
    cfg = RunConfig(run_id="r1", approach="tls_only", experiment="E0")
    sub = LogicalSubscriber(cfg, "sub-authorized", "sub-authorized-0", tmp_path / "id", tmp_path,
                            conn_factory=FakeConn)

    async def scenario():
        sub.bind(asyncio.get_running_loop())
        await sub.start()
        sub._on_message(None, None, SimpleNamespace(topic="keys/telemetry/s0/abe:x", payload=b"late"))
        await asyncio.sleep(0.02)
        await sub.stop()

    asyncio.run(scenario())
    names = [json.loads(l)["event"] for l in (tmp_path / "sub-authorized-sub-authorized-0.jsonl").read_text().splitlines()]
    assert "received" not in names and "rejected" not in names
