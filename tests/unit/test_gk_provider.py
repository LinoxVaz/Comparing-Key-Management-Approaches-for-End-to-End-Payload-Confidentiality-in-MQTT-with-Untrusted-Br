import asyncio
import base64
import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from common.wrap import wrap_key
from keyproviders.base import KeyDenied, KeyUnavailable
from keyproviders.gk import GkPublisherProvider, GkSubscriberProvider
from pki.init_pki import generate


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root = tmp_path_factory.mktemp("gkp")
    generate(root, 1)
    return root


def _kid(e):
    return f"gk:telemetry/s0:{e}:0"


class FakeService:
    """Stands in for ServiceClient: scripted SSE streams, recorded posts, scripted fetches."""

    def __init__(self, streams=(), fetch=None):
        self.streams = list(streams)
        self.posts = []
        self.fetch = fetch or {}

    async def stream_sse(self, path):
        if not self.streams:
            await asyncio.sleep(3600)
        item = self.streams.pop(0)
        if isinstance(item, Exception):
            raise item
        for ev in item:
            if isinstance(ev, Exception):
                raise ev
            if ev == "hang":
                await asyncio.sleep(3600)
            yield "key", json.dumps(ev)

    async def post_json(self, path, body):
        self.posts.append((path, body))

    async def get_json(self, path):
        r = self.fetch[path]
        if isinstance(r, int):
            req = httpx.Request("GET", "https://gk-server" + path)
            raise httpx.HTTPStatusError("x", request=req, response=httpx.Response(r, request=req))
        return r

    async def aclose(self):
        pass


def _ev(pki, subject, container, epoch, dek):
    pub = load_pem_public_key((pki / container / subject / "wrap.pub").read_bytes())
    return {"kid": _kid(epoch), "epoch": epoch,
            "wrapped": base64.b64encode(wrap_key(dek, pub, subject, _kid(epoch))).decode()}


def _pub(pki, service, events):
    return GkPublisherProvider("publisher", pki / "publisher" / "publisher", "https://gk-server:8443",
                               lambda e, **f: events.append((e, f)), client=service)


def _sub(pki, service, events):
    return GkSubscriberProvider("sub-authorized-0", pki / "sub-authorized" / "sub-authorized-0",
                                "https://gk-server:8443", lambda e, **f: events.append((e, f)),
                                client=service)


def test_publisher_current_switches_on_newer_epoch(pki):
    d = [os.urandom(32) for _ in range(2)]
    svc = FakeService()
    p = _pub(pki, svc, [])

    async def go():
        for e in (0, 1, 0):
            await p._client.handle_event(_ev(pki, "publisher", "publisher", e, d[e % 2]))

    asyncio.run(go())
    assert p.current("telemetry/s0") == (_kid(1), d[1])


def test_publisher_current_raises_before_first_key(pki):
    with pytest.raises(KeyUnavailable):
        _pub(pki, FakeService(), []).current("telemetry/s0")


def test_publisher_start_waits_for_first_key(pki):
    dek = os.urandom(32)
    svc = FakeService(streams=[[_ev(pki, "publisher", "publisher", 0, dek), "hang"]])
    p = _pub(pki, svc, [])

    async def go():
        await p.start()
        cur = p.current("telemetry/s0")
        await p.stop()
        return cur

    assert asyncio.run(go()) == (_kid(0), dek)


def test_subscriber_get_waits_for_push(pki):
    dek = os.urandom(32)
    events = []
    s = _sub(pki, FakeService(), events)

    async def go():
        waiter = asyncio.ensure_future(s.get(_kid(1), "telemetry/s0"))
        await asyncio.sleep(0.01)
        assert not waiter.done()
        await s._client.handle_event(_ev(pki, "sub-authorized-0", "sub-authorized", 1, dek))
        return await asyncio.wait_for(waiter, 1)

    assert asyncio.run(go()) == dek
    assert s.cached(_kid(1)) == dek
    assert [f["op"] for e, f in events if e == "crypto_op"] == ["unwrap"]


def test_subscriber_get_fetches_missed_key(pki):
    d1, d2 = os.urandom(32), os.urandom(32)
    svc = FakeService(fetch={f"/keys/{_kid(1)}": _ev(pki, "sub-authorized-0", "sub-authorized", 1, d1)})
    s = _sub(pki, svc, [])

    async def go():
        await s._client.handle_event(_ev(pki, "sub-authorized-0", "sub-authorized", 2, d2))
        return await s.get(_kid(1), "telemetry/s0")

    assert asyncio.run(go()) == d1


def test_fetch_403_is_key_denied(pki):
    svc = FakeService(fetch={f"/keys/{_kid(0)}": 403, f"/keys/{_kid(1)}": 500})
    s = _sub(pki, svc, [])

    async def go():
        await s._client.handle_event(_ev(pki, "sub-authorized-0", "sub-authorized", 2, os.urandom(32)))
        with pytest.raises(KeyDenied):
            await s.get(_kid(0), "telemetry/s0")
        with pytest.raises(KeyUnavailable):
            await s.get(_kid(1), "telemetry/s0")

    asyncio.run(go())


def test_ack_posted_after_unwrap(pki):
    svc = FakeService()
    s = _sub(pki, svc, [])
    asyncio.run(s._client.handle_event(_ev(pki, "sub-authorized-0", "sub-authorized", 0, os.urandom(32))))
    assert svc.posts == [("/keys/ack", {"kid": _kid(0)})]


def test_wrapped_for_other_member_is_rejected_not_crash(pki):
    events = []
    s = _sub(pki, FakeService(), events)
    bad = _ev(pki, "publisher", "publisher", 0, os.urandom(32))  # wrapped for someone else
    asyncio.run(s._client.handle_event(bad))
    assert s.cached(_kid(0)) is None
    assert [e for e, _ in events if e == "unwrap_failed"] == ["unwrap_failed"]


def test_reconnect_after_drop_gets_current_key(pki):
    d0, d2 = os.urandom(32), os.urandom(32)
    svc = FakeService(streams=[
        [_ev(pki, "sub-authorized-0", "sub-authorized", 0, d0), ConnectionError("drop")],
        [_ev(pki, "sub-authorized-0", "sub-authorized", 2, d2), "hang"],
    ])
    events = []
    s = _sub(pki, svc, events)

    async def go():
        await s.start()
        for _ in range(100):
            if s.cached(_kid(2)):
                break
            await asyncio.sleep(0.02)
        await s.stop()

    asyncio.run(go())
    assert s.cached(_kid(2)) == d2
    assert "stream_reconnect" in [e for e, _ in events]


def test_waiter_for_skipped_epoch_is_fetched(pki):
    """Stream drops, reconnect delivers epoch 2: a get() parked on epoch 1 must fetch it."""
    d1, d2 = os.urandom(32), os.urandom(32)
    svc = FakeService(fetch={f"/keys/{_kid(1)}": _ev(pki, "sub-authorized-0", "sub-authorized", 1, d1)})
    s = _sub(pki, svc, [])

    async def go():
        await s._client.handle_event(_ev(pki, "sub-authorized-0", "sub-authorized", 0, os.urandom(32)))
        waiter = asyncio.ensure_future(s.get(_kid(1), "telemetry/s0"))
        await asyncio.sleep(0.01)
        await s._client.handle_event(_ev(pki, "sub-authorized-0", "sub-authorized", 2, d2))
        return await asyncio.wait_for(waiter, 1)

    assert asyncio.run(go()) == d1
