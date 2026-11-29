import asyncio
import base64
import json
import time

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common import abe
from common.config import RunConfig
from common.trust import PublisherTrust
from keyproviders.abe import AbePublisherProvider, AbeSubscriberProvider
from keyproviders.base import KeyDenied
from pki.init_pki import generate
from services.abe_authority.core import Authority


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    root = tmp_path_factory.mktemp("abep")
    generate(root, 1)
    key = lambda c: load_pem_private_key((root / c / c / "sign.key").read_bytes(), None)
    trust = PublisherTrust.from_dir(root / "public", root / "ca-private" / "ca.crt")

    async def members(mv):
        return [{"subject": "sub-authorized-0", "role": "subscriber", "wrap_pub": ""}]

    auth = Authority(members, lambda e, **f: None)
    auth.setup()
    asyncio.run(auth.issue_all("initial"))
    return {"root": root, "pub_key": key("publisher"), "rogue_key": key("rogue"), "auth": auth,
            "trust": PublisherTrust({"publisher": trust.get("publisher")})}


class FakeAuthorityClient:
    def __init__(self, auth, streams):
        self._auth = auth
        self.streams = list(streams)

    async def get_json(self, path):
        assert path == "/params"
        return {"pk": base64.b64encode(self._auth.pk_bytes).decode()}

    async def stream_sse(self, path):
        if not self.streams:
            await asyncio.sleep(3600)
        for ev in self.streams.pop(0):
            if ev == "hang":
                await asyncio.sleep(3600)
            if isinstance(ev, float):
                await asyncio.sleep(ev)
                continue
            yield ev[0], json.dumps(ev[1])

    async def aclose(self):
        pass


class FakeChannel:
    """Retained store: publish_retained overwrites; fetch_retained pops scripted overrides first."""

    def __init__(self):
        self.retained, self.published, self.overrides = {}, [], {}

    def publish_retained(self, topic, payload):
        self.retained[topic] = payload
        self.published.append(topic)

    async def fetch_retained(self, topic):
        if self.overrides.get(topic):
            return self.overrides[topic].pop(0)
        for _ in range(200):
            if topic in self.retained:
                return self.retained[topic]
            await asyncio.sleep(0.005)
        raise TimeoutError(topic)


def _cfg(period=0.15):
    return RunConfig(run_id="r1", approach="abe", experiment="E0", rotation_period_s=period,
                     duration_s=5, warmup_s=1, t0_ns=time.time_ns())


def _uk_event(auth, mv=None):
    return ("userkey", {"member_version": auth.member_version if mv is None else mv,
                        "key": base64.b64encode(auth.user_key("sub-authorized-0")).decode()})


def _publisher(world, channel, streams, events, cfg=None):
    return AbePublisherProvider("publisher", world["root"] / "publisher" / "publisher",
                                "https://abe-authority:8443", lambda e, **f: events.append((e, f)),
                                cfg or _cfg(), channel, world["pub_key"],
                                client=FakeAuthorityClient(world["auth"], streams),
                                first_key_timeout_s=5)


def _subscriber(world, channel, streams, events):
    return AbeSubscriberProvider("sub-authorized-0",
                                 world["root"] / "sub-authorized" / "sub-authorized-0",
                                 "https://abe-authority:8443", lambda e, **f: events.append((e, f)),
                                 channel, world["trust"],
                                 client=FakeAuthorityClient(world["auth"], streams),
                                 first_key_timeout_s=5)


def test_publisher_rotation_publishes_signed_retained_then_switches(world):
    ch, events = FakeChannel(), []
    p = _publisher(world, ch, [[("version", {"member_version": 0}), "hang"]], events)

    async def go():
        await p.start()
        for _ in range(100):
            if p.current("telemetry/s0")[0].split(":")[-2] != "0":
                break
            await asyncio.sleep(0.01)
        await p.stop()

    asyncio.run(go())
    assert ch.published[:2] == ["keys/telemetry/s0/abe:telemetry/s0:0:0",
                                "keys/telemetry/s0/abe:telemetry/s0:1:0"]
    kid, dek = p.current("telemetry/s0")
    ctb = abe.open_key_message(ch.retained[f"keys/telemetry/s0/{kid}"], world["trust"], kid)
    uk = abe.loads(world["auth"].user_key("sub-authorized-0"))
    assert abe.decapsulate(world["auth"].pk, uk, abe.ct_from_bytes(ctb, 0), 0) == dek
    assert len([f for e, f in events if e == "crypto_op" and f["op"] == "abe_encap"]) >= 2


def test_publisher_bumps_on_new_member_version(world):
    ch, events = FakeChannel(), []
    streams = [[("version", {"member_version": 0}), 0.05, ("version", {"member_version": 1}), "hang"]]
    p = _publisher(world, ch, streams, events, cfg=_cfg(period=60))

    async def go():
        await p.start()
        for _ in range(100):
            if p.current("telemetry/s0")[0].endswith(":1"):
                break
            await asyncio.sleep(0.01)
        await p.stop()

    asyncio.run(go())
    assert p.current("telemetry/s0")[0] == "abe:telemetry/s0:1:1"
    assert [f["reason"] for e, f in events if e == "rotation_started"] == ["initial", "revocation"]


def _published(world, ch, epoch=0, mv=0):
    kid = f"abe:telemetry/s0:{epoch}:{mv}"
    dek, ct = abe.encapsulate(world["auth"].pk, mv)
    ch.publish_retained(f"keys/telemetry/s0/{kid}",
                        abe.sign_key_message(kid, abe.ct_to_bytes(ct), world["pub_key"], "publisher", epoch))
    return kid, dek


def test_subscriber_fetches_retained_and_decapsulates(world):
    ch, events = FakeChannel(), []
    kid, dek = _published(world, ch)
    s = _subscriber(world, ch, [[_uk_event(world["auth"]), "hang"]], events)

    async def go():
        await s.start()
        got = await s.get(kid, "telemetry/s0")
        await s.stop()
        return got

    assert asyncio.run(go()) == dek and s.cached(kid) == dek
    assert [f["op"] for e, f in events if e == "crypto_op"] == ["abe_decap"]


def test_subscriber_ignores_forged_retained_message(world):
    ch, events = FakeChannel(), []
    kid, dek = _published(world, ch)
    _, ct = abe.encapsulate(world["auth"].pk, 0)
    forged = abe.sign_key_message(kid, abe.ct_to_bytes(ct), world["rogue_key"], "publisher", 0)
    ch.overrides[f"keys/telemetry/s0/{kid}"] = [forged, b"garbage"]
    s = _subscriber(world, ch, [[_uk_event(world["auth"]), "hang"]], events)

    async def go():
        await s.start()
        got = await s.get(kid, "telemetry/s0")
        await s.stop()
        return got

    assert asyncio.run(go()) == dek
    assert len([e for e, _ in events if e == "key_message_rejected"]) == 2


def test_get_waits_for_new_user_key(world):
    ch, events = FakeChannel(), []
    auth = world["auth"]
    old_event = _uk_event(auth, mv=0)

    async def go():
        s = _subscriber(world, ch, [[old_event, "hang"]], events)
        await s.start()
        await auth.revoke("someone-else", f"n-{time.time_ns()}")
        kid, dek = _published(world, ch, epoch=5, mv=auth.member_version)
        waiter = asyncio.ensure_future(s.get(kid, "telemetry/s0"))
        await asyncio.sleep(0.05)
        assert not waiter.done()
        await s._on_userkey("userkey", _uk_event(auth)[1])
        got = await asyncio.wait_for(waiter, 5)
        await s.stop()
        return got == dek

    assert asyncio.run(go())


def test_revoked_subscriber_is_denied(world):
    """Holds only an older member_version key: a newer-version ciphertext is KeyDenied."""
    ch, events = FakeChannel(), []
    auth = world["auth"]
    old = ("userkey", {"member_version": 0,
                       "key": base64.b64encode(abe.dumps(abe.scheme().keygen(
                           auth.pk, auth._msk, abe.attributes_for(0)))).decode()})
    newer_mv = auth.member_version + 1
    kid, _ = _published(world, ch, epoch=9, mv=newer_mv)

    async def go():
        s = _subscriber(world, ch, [[old, ("userkey", {
            "member_version": newer_mv,
            "key": base64.b64encode(abe.dumps(abe.scheme().keygen(
                auth.pk, auth._msk, abe.attributes_for(newer_mv - 1)))).decode()}), "hang"]], events)
        await s.start()
        await asyncio.sleep(0.05)
        with pytest.raises(KeyDenied):
            await s.get(kid, "telemetry/s0")
        await s.stop()

    asyncio.run(go())


class SlowStartClient(FakeAuthorityClient):
    """The authority is not listening yet for the first two /params calls."""

    def __init__(self, auth, streams):
        super().__init__(auth, streams)
        self.param_calls = 0

    async def get_json(self, path):
        self.param_calls += 1
        if self.param_calls <= 2:
            raise ConnectionError("authority not up yet")
        return await super().get_json(path)


def _mv0_key_event(auth):
    key = abe.scheme().keygen(auth.pk, auth._msk, abe.attributes_for(0))
    return ("userkey", {"member_version": 0, "key": base64.b64encode(abe.dumps(key)).decode()})


def test_providers_retry_params_until_authority_is_up(world):
    ch, events = FakeChannel(), []
    pub = AbePublisherProvider("publisher", world["root"] / "publisher" / "publisher",
                               "https://abe-authority:8443", lambda e, **f: events.append((e, f)),
                               _cfg(period=60), ch, world["pub_key"], first_key_timeout_s=5,
                               client=SlowStartClient(world["auth"], [[("version", {"member_version": 0}), "hang"]]))
    sub = AbeSubscriberProvider("sub-authorized-0", world["root"] / "sub-authorized" / "sub-authorized-0",
                                "https://abe-authority:8443", lambda e, **f: events.append((e, f)),
                                ch, world["trust"], first_key_timeout_s=5,
                                client=SlowStartClient(world["auth"], [[_mv0_key_event(world["auth"]), "hang"]]))

    async def go():
        await pub.start()
        await sub.start()
        kid, dek = pub.current("telemetry/s0")
        got = await sub.get(kid, "telemetry/s0")
        await pub.stop()
        await sub.stop()
        return got == dek

    assert asyncio.run(go())
    assert len([e for e, _ in events if e == "params_fetch_failed"]) == 4


def test_revoked_subscriber_denied_promptly_on_keyless_event(world):
    ch, events = FakeChannel(), []
    auth = world["auth"]
    target = auth.member_version + 7
    kid, _ = _published(world, ch, epoch=11, mv=target)

    async def go():
        s = _subscriber(world, ch, [[_mv0_key_event(auth), ("userkey", {"member_version": target, "key": None}), "hang"]], events)
        await s.start()
        await asyncio.sleep(0.05)
        t = time.monotonic()
        with pytest.raises(KeyDenied):
            await asyncio.wait_for(s.get(kid, "telemetry/s0"), 2)
        await s.stop()
        return time.monotonic() - t

    assert asyncio.run(go()) < 0.5
