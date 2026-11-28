import asyncio

from services.kas.core import KeyStore


class Recorder:
    def __init__(self):
        self.events = []

    def __call__(self, event, **fields):
        self.events.append((event, fields))

    def named(self, name):
        return [f for e, f in self.events if e == name]


def test_rotation_idempotent_and_history():
    rec = Recorder()
    store = KeyStore("telemetry/s0", rec)

    async def go():
        return [await store.rotate(e, "periodic") for e in (0, 1, 1, 2)]

    assert asyncio.run(go()) == [True, True, False, True]
    assert sorted(store.epochs) == [0, 1, 2] and store.current_epoch == 2
    deks = set()
    for e in (0, 1, 2):
        epoch, dek = store.lookup(store.kid_for(e))
        assert epoch == e and len(dek) == 32
        deks.add(dek)
    assert len(deks) == 3
    assert [f["epoch"] for f in rec.named("epoch_created")] == [0, 1, 2]
    assert len([f for e, f in rec.events if e == "crypto_op" and f["op"] == "dek_gen"]) == 3


def test_lookup_rejects_bad_kids():
    store = KeyStore("telemetry/s0", Recorder())
    asyncio.run(store.rotate(0, "initial"))
    for bad in ("kas:telemetry/other:0:0", "gk:telemetry/s0:0:0", "kas:telemetry/s0:9:0", "garbage"):
        assert store.lookup(bad) is None
    assert store.kid_for(0) == "kas:telemetry/s0:0:0"
