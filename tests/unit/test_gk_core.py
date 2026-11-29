import asyncio
import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from common.wrap import unwrap_key
from services.gk_server.core import GroupKeyManager

MEMBERS = {f"m{i}": X25519PrivateKey.generate() for i in range(3)}


def _pem(k):
    return k.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


async def members_source(epoch):
    return [{"subject": s, "role": "subscriber", "wrap_pub": _pem(k)} for s, k in MEMBERS.items()]


class Recorder:
    def __init__(self):
        self.events = []

    def __call__(self, event, **fields):
        self.events.append((event, fields))

    def ops(self, op):
        return [f for e, f in self.events if e == "crypto_op" and f["op"] == op]

    def named(self, name):
        return [f for e, f in self.events if e == name]


def _mgr():
    rec = Recorder()
    return GroupKeyManager("telemetry/s0", members_source, rec), rec


def test_initial_rotation_wraps_for_every_member():
    m, rec = _mgr()
    assert asyncio.run(m.rotate(0, "initial"))
    deks = set()
    for s, k in MEMBERS.items():
        kid, blob = m.wrapped_for(s)
        assert kid == "gk:telemetry/s0:0:0"
        deks.add(unwrap_key(blob, k, s, kid))
    assert len(deks) == 1 and len(deks.pop()) == 32
    assert len(rec.ops("wrap")) == 3 and len(rec.ops("dek_gen")) == 1
    (w,) = rec.named("rotation_wrapped")
    assert w["n"] == 3 and w["bytes"] > 0


def test_rotation_is_idempotent():
    m, rec = _mgr()

    async def go():
        return [await m.rotate(1, "periodic"), await m.rotate(1, "periodic"), await m.rotate(0, "x")]

    assert asyncio.run(go()) == [True, False, False]
    assert list(m.epochs) == [1] and m.current_epoch == 1
    assert len(rec.named("rotation_started")) == 1


def test_concurrent_duplicate_rotation_creates_one_epoch():
    m, _ = _mgr()

    async def go():
        return await asyncio.gather(m.rotate(1, "a"), m.rotate(1, "b"))

    assert sorted(asyncio.run(go())) == [False, True]
    assert list(m.epochs) == [1]


def test_non_member_gets_none():
    m, _ = _mgr()
    asyncio.run(m.rotate(0, "initial"))
    assert m.wrapped_for("rogue") is None
    assert not m.ever_member("rogue") and m.ever_member("m0")


def test_rotation_completed_after_all_acks():
    m, rec = _mgr()
    asyncio.run(m.rotate(0, "initial"))
    kid = m.wrapped_for("m0")[0]
    m.ack("m0", kid)
    m.ack("m1", kid)
    assert rec.named("rotation_completed") == []
    m.ack("m2", kid)
    m.ack("m2", kid)
    m.ack("rogue", kid)
    (done,) = rec.named("rotation_completed")
    assert done["epoch"] == 0 and done["n"] == 3 and done["duration_ns"] >= 0


def test_history_retained():
    m, _ = _mgr()

    async def go():
        for e in range(3):
            await m.rotate(e, "periodic")

    asyncio.run(go())
    kid0, blob0 = m.wrapped_for("m0", 0)
    assert kid0 == "gk:telemetry/s0:0:0"
    assert unwrap_key(blob0, MEMBERS["m0"], "m0", kid0) != unwrap_key(
        m.wrapped_for("m0")[1], MEMBERS["m0"], "m0", m.wrapped_for("m0")[0])


def test_revocation_during_periodic_rotation_is_not_swallowed():
    """A revocation notified while a periodic rotation is still fetching members must create
    its own, later epoch (the target is chosen under the lock)."""
    gate = asyncio.Event()
    revoked = set()

    async def slow_members(epoch):
        if epoch == 1:
            await gate.wait()
        return [m for m in await members_source(epoch) if m["subject"] not in revoked]

    rec = Recorder()
    m = GroupKeyManager("telemetry/s0", slow_members, rec)

    async def go():
        await m.rotate(0, "initial")
        periodic = asyncio.ensure_future(m.rotate(1, "periodic"))
        await asyncio.sleep(0.01)
        revoked.add("m2")
        revocation = asyncio.ensure_future(m.rotate_next("revocation"))
        await asyncio.sleep(0.01)
        gate.set()
        await asyncio.gather(periodic, revocation)

    asyncio.run(go())
    assert [m.epochs[e]["reason"] for e in sorted(m.epochs)] == ["initial", "periodic", "revocation"]
    assert m.wrapped_for("m2") is None
