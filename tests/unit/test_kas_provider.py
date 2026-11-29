import asyncio
import base64
import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from common.wrap import wrap_key
from keyproviders.base import KeyDenied, KeyUnavailable
from keyproviders.kas import KasPublisherProvider, KasSubscriberProvider
from pki.init_pki import generate


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root = tmp_path_factory.mktemp("kasp")
    generate(root, 1)
    return root


def _kid(e):
    return f"kas:telemetry/s0:{e}:0"


def _status(code):
    req = httpx.Request("POST", "https://kas/key")
    return httpx.HTTPStatusError("x", request=req, response=httpx.Response(code, request=req))


class FakeKas:
    """Scripted KAS: /key answers per kid (list = successive answers), SSE epoch streams."""

    def __init__(self, pki, subject, container, keys, script=None, streams=()):
        pub = load_pem_public_key((pki / container / subject / "wrap.pub").read_bytes())
        self._wrap = lambda kid: wrap_key(keys[kid], pub, subject, kid)
        self.script = {k: list(v) for k, v in (script or {}).items()}
        self.posts = []
        self.streams = list(streams)

    async def post_json(self, path, body):
        kid = body["kid"]
        self.posts.append(kid)
        answers = self.script.get(kid)
        answer = answers.pop(0) if answers else "ok"
        if isinstance(answer, int):
            raise _status(answer)
        if isinstance(answer, Exception):
            raise answer
        return {"kid": kid, "epoch": int(kid.split(":")[-2]),
                "wrapped": base64.b64encode(self._wrap(kid)).decode()}

    async def stream_sse(self, path):
        if not self.streams:
            await asyncio.sleep(3600)
        for ev in self.streams.pop(0):
            if ev == "hang":
                await asyncio.sleep(3600)
            if isinstance(ev, float):  # pause between events
                await asyncio.sleep(ev)
                continue
            yield "epoch", json.dumps(ev)

    async def aclose(self):
        pass


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def _sub(pki, svc, events, ttl=8.0, clock=None):
    return KasSubscriberProvider("sub-authorized-0", pki / "sub-authorized" / "sub-authorized-0",
                                 "https://kas:8443", lambda e, **f: events.append((e, f)),
                                 cache_ttl_s=ttl, client=svc, clock=clock or Clock())


def _pub(pki, svc, events):
    return KasPublisherProvider("publisher", pki / "publisher" / "publisher", "https://kas:8443",
                                lambda e, **f: events.append((e, f)), first_key_timeout_s=2,
                                client=svc, retry_min_s=0.01)


def test_subscriber_requests_and_caches(pki):
    key = os.urandom(32)
    svc = FakeKas(pki, "sub-authorized-0", "sub-authorized", {_kid(0): key})
    s = _sub(pki, svc, [])
    assert s.cached(_kid(0)) is None
    assert asyncio.run(s.get(_kid(0), "telemetry/s0")) == key
    assert s.cached(_kid(0)) == key and svc.posts == [_kid(0)]


def test_ttl_expiry_triggers_new_request(pki):
    key = os.urandom(32)
    svc = FakeKas(pki, "sub-authorized-0", "sub-authorized", {_kid(0): key})
    clock, events = Clock(), []
    s = _sub(pki, svc, events, ttl=8.0, clock=clock)
    asyncio.run(s.get(_kid(0), "telemetry/s0"))
    clock.t += 7.9
    assert s.cached(_kid(0)) == key
    clock.t += 0.2
    assert s.cached(_kid(0)) is None
    assert [f["kid"] for e, f in events if e == "key_cache_expired"] == [_kid(0)]
    asyncio.run(s.get(_kid(0), "telemetry/s0"))
    assert svc.posts == [_kid(0), _kid(0)]


def test_denied_and_unavailable_mapping(pki):
    keys = {_kid(e): os.urandom(32) for e in range(3)}
    svc = FakeKas(pki, "sub-authorized-0", "sub-authorized", keys,
                  script={_kid(0): [403], _kid(1): [404], _kid(2): [503]})
    s = _sub(pki, svc, [])
    with pytest.raises(KeyDenied):
        asyncio.run(s.get(_kid(0), "telemetry/s0"))
    for e in (1, 2):
        with pytest.raises(KeyUnavailable):
            asyncio.run(s.get(_kid(e), "telemetry/s0"))
    assert all(s.cached(_kid(e)) is None for e in range(3))


def test_publisher_switches_after_fetch(pki):
    keys = {_kid(e): os.urandom(32) for e in range(2)}
    svc = FakeKas(pki, "publisher", "publisher", keys,
                  streams=[[{"kid": _kid(0), "epoch": 0}, {"kid": _kid(1), "epoch": 1}, "hang"]])
    p = _pub(pki, svc, [])

    async def go():
        await p.start()
        for _ in range(100):
            if p.current("telemetry/s0")[0] == _kid(1):
                break
            await asyncio.sleep(0.01)
        cur = p.current("telemetry/s0")
        await p.stop()
        return cur

    assert asyncio.run(go()) == (_kid(1), keys[_kid(1)])


def test_publisher_keeps_old_key_until_fetch_succeeds(pki):
    keys = {_kid(e): os.urandom(32) for e in range(2)}
    svc = FakeKas(pki, "publisher", "publisher", keys,
                  script={_kid(1): [ConnectionError("x"), 503]},
                  streams=[[{"kid": _kid(0), "epoch": 0}, 0.05, {"kid": _kid(1), "epoch": 1}, "hang"]])
    events = []
    p = _pub(pki, svc, events)
    seen = []

    async def go():
        await p.start()
        for _ in range(200):
            seen.append(p.current("telemetry/s0")[0])
            if seen[-1] == _kid(1):
                break
            await asyncio.sleep(0.005)
        await p.stop()

    asyncio.run(go())
    assert seen[0] == _kid(0) and seen[-1] == _kid(1)
    assert set(seen) == {_kid(0), _kid(1)}
    assert len([e for e, _ in events if e == "key_fetch_failed"]) == 2


def test_publisher_current_raises_before_first_key(pki):
    with pytest.raises(KeyUnavailable):
        _pub(pki, FakeKas(pki, "publisher", "publisher", {}), []).current("telemetry/s0")
