"""ProtectedReceiver: spec §7.1 processing order, every rejection reason, the pending-key
buffer (§6) and fail-closed behaviour (§14)."""
import asyncio
import os
import time

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common.envelope import open_encrypted, open_signed, seal
from common.pipeline import Accepted, ProtectedReceiver, ProtectedSender, Rejected
from common.replay import ReplayGuard
from common.telemetry import build_payload, msg_id_for
from common.trust import PublisherTrust
from keyproviders.static import StaticKeyProvider
from pki.init_pki import generate

TOPIC = "telemetry/s0"
KID_A = "static:telemetry/s0:0:0"
KID_B = "static:telemetry/s0:1:0"
AES = {KID_A: os.urandom(32), KID_B: os.urandom(32)}


@pytest.fixture(scope="module")
def ids(tmp_path_factory):
    root = tmp_path_factory.mktemp("rx")
    generate(root, 1)

    def key(container):
        return load_pem_private_key((root / container / container / "sign.key").read_bytes(), None)

    trust = PublisherTrust.from_dir(root / "public", root / "ca-private" / "ca.crt")
    trust = PublisherTrust({"publisher": trust.get("publisher")})  # only the publisher is authorized
    return {"publisher": key("publisher"), "rogue": key("rogue"), "trust": trust}


def msg(ids, seq, kid=KID_A, signer="publisher", publisher_id="publisher", pt=None):
    plaintext = pt if pt is not None else build_payload("r1", 1, seq, 256)
    return seal(AES.get(kid, os.urandom(32)), kid, TOPIC, plaintext, ids[signer], publisher_id,
                seq, time.time_ns())


class Harness:
    def __init__(self, ids, provider=None, pending_limit=1000, timeout=5.0):
        self.results, self.events = [], []
        self.provider = provider or StaticKeyProvider(AES)
        self.rx = ProtectedReceiver(self.provider, ids["trust"], ReplayGuard(1024), self.results.append,
                                    self._emit, pending_limit=pending_limit, key_wait_timeout_s=timeout)

    def _emit(self, event, **fields):
        self.events.append((event, fields))

    async def feed(self, *items, topic=TOPIC):
        for data in items:
            await self.rx.receive(topic, data)
        await self.rx.drain()

    def reasons(self):
        return [r.reason if isinstance(r, Rejected) else "accepted" for r in self.results]


def run(coro):
    return asyncio.run(coro)


def test_accepts_with_cached_key(ids):
    h = Harness(ids)
    run(h.feed(msg(ids, 0)))
    assert h.results == [Accepted(msg_id_for(1, 0), 0, "publisher", KID_A, None)]
    ops = [f["op"] for e, f in h.events if e == "crypto_op"]
    assert ops == ["verify", "decrypt"]


def _cases(ids):
    return {
        "malformed_garbage": (lambda: [b"\x00garbage"], {}, ["malformed"]),
        "unknown_publisher": (lambda: [msg(ids, 0, signer="rogue", publisher_id="rogue")], {}, ["unknown_publisher"]),
        "bad_signature": (lambda: [msg(ids, 0, signer="rogue")], {}, ["bad_signature"]),
        "replay": (lambda: [m := msg(ids, 0), m], {}, ["accepted", "replay"]),
        "key_denied": (lambda: [msg(ids, 0)], {"provider": StaticKeyProvider(AES, denied={KID_A}, preloaded=False)},
                       ["key_denied"]),
        "key_unavailable": (lambda: [msg(ids, 0, kid="static:telemetry/s0:9:0")], {}, ["key_unavailable"]),
        "malformed_plaintext": (lambda: [msg(ids, 0, pt=b'{"not":"telemetry"}')], {}, ["malformed"]),
    }


@pytest.mark.parametrize("case", ["malformed_garbage", "unknown_publisher", "bad_signature", "replay",
                                  "key_denied", "key_unavailable", "malformed_plaintext"])
def test_each_rejection_reason(ids, case):
    build, kw, expected = _cases(ids)[case]
    h = Harness(ids, **kw)
    run(h.feed(*build()))
    assert h.reasons() == expected


def test_moved_topic_is_decrypt_failed(ids):
    h = Harness(ids)
    run(h.feed(msg(ids, 0), topic="telemetry/s1"))
    assert h.reasons() == ["decrypt_failed"]
    assert h.results[0].seq == 0 and h.results[0].kid == KID_A and h.results[0].publisher_id == "publisher"


def test_bad_signature_does_not_advance_window(ids):
    h = Harness(ids)
    run(h.feed(msg(ids, 5, signer="rogue"), msg(ids, 5)))
    assert h.reasons() == ["bad_signature", "accepted"]


def test_pending_released_with_wait_time(ids):
    h = Harness(ids, provider=StaticKeyProvider(AES, delay_s=0.2, preloaded=False))
    run(h.feed(msg(ids, 0)))
    (res,) = h.results
    assert isinstance(res, Accepted) and res.wait_ns >= 0.2e9
    buffered = [f for e, f in h.events if e == "buffered"]
    assert len(buffered) == 1 and buffered[0]["kid"] == KID_A and buffered[0]["wait_ns"] >= 0.2e9


def test_one_fetch_per_kid_and_release_in_order(ids):
    provider = StaticKeyProvider(AES, delay_s=0.1, preloaded=False)
    h = Harness(ids, provider=provider)
    run(h.feed(*[msg(ids, s) for s in range(5)]))
    assert provider.get_calls == [KID_A]
    assert [r.seq for r in h.results] == [0, 1, 2, 3, 4]
    assert h.reasons() == ["accepted"] * 5


def test_two_kids_fetched_independently(ids):
    provider = StaticKeyProvider(AES, delay_s=0.05, preloaded=False)
    h = Harness(ids, provider=provider)
    run(h.feed(msg(ids, 0, kid=KID_A), msg(ids, 1, kid=KID_B)))
    assert sorted(provider.get_calls) == sorted([KID_A, KID_B])
    assert h.reasons() == ["accepted", "accepted"]


def test_replay_while_pending_rejected(ids):
    h = Harness(ids, provider=StaticKeyProvider(AES, delay_s=0.1, preloaded=False))
    m = msg(ids, 0)
    run(h.feed(m, m))
    assert h.reasons() == ["replay", "accepted"]


def test_pending_limit_overflow(ids):
    h = Harness(ids, provider=StaticKeyProvider(AES, delay_s=0.1, preloaded=False), pending_limit=2)
    run(h.feed(*[msg(ids, s) for s in range(3)]))
    assert h.reasons() == ["key_unavailable", "accepted", "accepted"]
    assert h.results[0].seq == 2


class ExplodingProvider(StaticKeyProvider):
    async def get(self, kid, topic):
        raise RuntimeError("boom")


def test_provider_error_and_timeout_fail_closed(ids):
    h = Harness(ids, provider=ExplodingProvider(AES, preloaded=False))
    run(h.feed(msg(ids, 0), msg(ids, 1)))
    assert h.reasons() == ["key_unavailable", "key_unavailable"]

    h = Harness(ids, provider=StaticKeyProvider(AES, delay_s=1.0, preloaded=False), timeout=0.1)
    t0 = time.monotonic()
    run(h.feed(msg(ids, 0)))
    assert h.reasons() == ["key_unavailable"]
    assert time.monotonic() - t0 < 0.9


def test_every_message_gets_exactly_one_result(ids):
    h = Harness(ids, provider=StaticKeyProvider(AES, delay_s=0.05, preloaded=False), pending_limit=3)
    items = [msg(ids, s) for s in range(6)] + [b"junk", msg(ids, 6, signer="rogue")]
    run(h.feed(*items))
    assert len(h.results) == len(items)


def test_sender_emits_crypto_ops_and_uses_current_kid(ids):
    events = []
    provider = StaticKeyProvider(AES, current_kid=KID_B)
    sender = ProtectedSender(provider, ids["publisher"], "publisher", lambda e, **f: events.append((e, f)))
    data = sender.protect(TOPIC, 3, build_payload("r1", 1, 3, 256))
    signed = open_signed(data)
    assert (signed.publisher_id, signed.seq) == ("publisher", 3)
    assert open_encrypted(signed.payload)[0] == KID_B
    ops = {f["op"]: f for e, f in events if e == "crypto_op"}
    assert set(ops) == {"encrypt", "sign"}
    assert all(f["duration_ns"] > 0 and f["bytes"] > 0 for f in ops.values())


class PushStyleProvider(StaticKeyProvider):
    """Like a GK push: the key lands in the cache before the waiting get() returns."""

    async def get(self, kid, topic):
        self.get_calls.append(kid)
        await asyncio.sleep(0.02)
        self._cache[kid] = AES[kid]
        await asyncio.sleep(0.05)
        return AES[kid]


def test_cached_message_does_not_overtake_pending_queue(ids):
    h = Harness(ids, provider=PushStyleProvider(AES, preloaded=False))

    async def scenario():
        await h.rx.receive(TOPIC, msg(ids, 0))
        await h.rx.receive(TOPIC, msg(ids, 1))
        await asyncio.sleep(0.04)  # key is now cached, fetch not yet returned
        await h.rx.receive(TOPIC, msg(ids, 2))
        await h.rx.drain()

    run(scenario())
    assert [r.seq for r in h.results] == [0, 1, 2]
    assert h.reasons() == ["accepted"] * 3


def test_key_fetch_events_emitted_by_pipeline(ids):
    h = Harness(ids, provider=StaticKeyProvider(AES, delay_s=0.05, preloaded=False))
    run(h.feed(msg(ids, 0), msg(ids, 1)))
    names = [e for e, _ in h.events]
    assert names.count("key_requested") == 1 and names.count("key_received") == 1
    (rx,) = [f for e, f in h.events if e == "key_received"]
    assert rx["kid"] == KID_A and rx["duration_ns"] >= 0.05e9


def test_wait_time_logged_for_messages_rejected_after_waiting(ids):
    h = Harness(ids, provider=StaticKeyProvider(AES, denied={KID_A}, delay_s=0.05, preloaded=False))
    run(h.feed(msg(ids, 0)))
    assert h.reasons() == ["key_denied"]
    assert [e for e, _ in h.events if e == "key_denied"] == ["key_denied"]
    (buf,) = [f for e, f in h.events if e == "buffered"]
    assert buf["outcome"] == "key_denied" and buf["wait_ns"] >= 0.05e9


def test_denial_backoff_limits_requests_for_denied_kid(ids):
    """After key_denied, further messages for that kid are rejected without asking the
    provider again until denial_backoff_s has passed (shared by every approach)."""
    provider = StaticKeyProvider(AES, denied={KID_A}, preloaded=False)
    h = Harness(ids, provider=provider)
    h.rx._denial_backoff_s = 0.2

    async def scenario():
        for s in range(5):
            await h.rx.receive(TOPIC, msg(ids, s))
            await h.rx.drain()
        await asyncio.sleep(0.25)
        await h.rx.receive(TOPIC, msg(ids, 5))
        await h.rx.drain()

    run(scenario())
    assert h.reasons() == ["key_denied"] * 6
    assert provider.get_calls == [KID_A, KID_A]  # once, then once more after the backoff
    assert [r.seq for r in h.results] == [0, 1, 2, 3, 4, 5]


def test_key_message_on_telemetry_topic_is_malformed_and_burns_no_seq(ids):
    from common.abe import sign_key_message
    h = Harness(ids)
    key_msg = sign_key_message("abe:telemetry/s0:0:0", b"ct", ids["publisher"], "publisher", 0)
    run(h.feed(key_msg, msg(ids, 0)))
    assert h.reasons() == ["malformed", "accepted"]
