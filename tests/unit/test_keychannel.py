import asyncio
import threading
from types import SimpleNamespace

from clients.keychannel import KeyChannel


class FakePaho:
    def __init__(self):
        self.calls = []
        self.callbacks = {}

    def message_callback_add(self, topic, cb):
        self.calls.append(("add", topic))
        self.callbacks[topic] = cb

    def message_callback_remove(self, topic):
        self.calls.append(("remove", topic))
        self.callbacks.pop(topic, None)

    def subscribe(self, topic, qos):
        self.calls.append(("sub", topic, qos))

    def unsubscribe(self, topic):
        self.calls.append(("unsub", topic))

    def publish(self, topic, payload, qos, retain):
        self.calls.append(("pub", topic, payload, qos, retain))


def test_fetch_retained_resolves_from_paho_thread():
    paho, events = FakePaho(), []
    ch = KeyChannel(lambda e, **f: events.append((e, f)))
    topic = "keys/telemetry/s0/abe:telemetry/s0:0:0"

    async def go():
        ch.bind(SimpleNamespace(client=paho), asyncio.get_running_loop())
        fut = asyncio.ensure_future(ch.fetch_retained(topic))
        await asyncio.sleep(0.01)
        msg = SimpleNamespace(topic=topic, payload=b"retained-bytes")
        t = threading.Thread(target=paho.callbacks[topic], args=(None, None, msg))
        t.start()
        t.join()
        return await asyncio.wait_for(fut, 1)

    assert asyncio.run(go()) == b"retained-bytes"
    assert ("sub", topic, 1) in paho.calls and ("unsub", topic) in paho.calls
    assert ("remove", topic) in paho.calls and topic not in paho.callbacks
    assert [f for e, f in events if e == "ctrl_bytes"] == [
        {"direction": "in", "bytes": len(b"retained-bytes"), "peer": "broker", "path": topic}]


def test_publish_retained_sets_retain_qos1():
    paho, events = FakePaho(), []
    ch = KeyChannel(lambda e, **f: events.append((e, f)))
    ch.bind(SimpleNamespace(client=paho), None)
    ch.publish_retained("keys/t/k", b"abc")
    assert paho.calls == [("pub", "keys/t/k", b"abc", 1, True)]
    assert [f["direction"] for e, f in events if e == "ctrl_bytes"] == ["out"]
