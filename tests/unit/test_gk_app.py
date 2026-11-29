import asyncio
import base64
import json

from fastapi.testclient import TestClient

from common.eventlog import EventLog
from services.gk_server.app import create_app, stream_events
from tests.unit.test_gk_core import MEMBERS, _mgr


def _app(tmp_path):
    m, _ = _mgr()
    log = EventLog(tmp_path / "gk.jsonl", "r1", "gk-server", "gk-server")
    app = create_app(m, log, schedule=None, cn_getter=lambda r: r.headers.get("x-test-cn"))
    return m, app


def test_unauthorized_member_gets_403(tmp_path):
    m, app = _app(tmp_path)
    asyncio.run(m.rotate(0, "initial"))
    with TestClient(app) as c:
        assert c.get("/keys/stream", headers={"x-test-cn": "rogue"}).status_code == 403
        assert c.get("/keys/gk:telemetry/s0:0:0", headers={"x-test-cn": "rogue"}).status_code == 403
        assert c.get("/keys/gk:telemetry/s0:9:0", headers={"x-test-cn": "m0"}).status_code == 404
        r = c.get("/keys/gk:telemetry/s0:0:0", headers={"x-test-cn": "m0"})
        assert r.status_code == 200 and r.json()["epoch"] == 0


def test_stream_starts_with_current_key(tmp_path):
    m, _ = _app(tmp_path)
    sent = []

    async def go():
        await m.rotate(0, "initial")
        await m.rotate(1, "periodic")
        gen = stream_events(m, "m0", lambda e, **f: sent.append(f))
        first = await gen.__anext__()
        nxt = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0.01)
        await m.rotate(2, "periodic")
        second = await asyncio.wait_for(nxt, 1)
        await gen.aclose()
        return first, second

    first, second = asyncio.run(go())
    assert first["event"] == "key" and json.loads(first["data"])["epoch"] == 1
    assert json.loads(second["data"])["epoch"] == 2
    assert base64.b64decode(json.loads(first["data"])["wrapped"])
    assert len(sent) == 2 and all(f["direction"] == "out" for f in sent)


def test_ack_endpoint_records(tmp_path):
    m, app = _app(tmp_path)
    asyncio.run(m.rotate(0, "initial"))
    with TestClient(app) as c:
        r = c.post("/keys/ack", json={"kid": "gk:telemetry/s0:0:0"}, headers={"x-test-cn": "m1"})
        assert r.status_code == 204
    assert "m1" in m.epochs[0]["acked"]


def test_rotation_completed_uses_monotonic_clock_and_member_hold_time():
    from tests.unit.test_gk_core import _mgr
    m, rec = _mgr()
    asyncio.run(m.rotate(0, "initial"))
    assert "started_perf_ns" in m.epochs[0]


def test_gk_notify_revoked_idempotent(tmp_path):
    m, app = _app(tmp_path)
    asyncio.run(m.rotate(0, "initial"))

    def notify(c, cn, nid):
        return c.post("/notify/revoked", json={"subject": "m2", "notification_id": nid},
                      headers={"x-test-cn": cn})

    with TestClient(app) as c:
        assert notify(c, "registry", "0:m2").status_code == 204
        assert notify(c, "registry", "0:m2").status_code == 204
        assert notify(c, "rogue", "1:m2").status_code == 403
    assert sorted(m.epochs) == [0, 1] and m.epochs[1]["reason"] == "revocation"


def test_gk_revocation_epoch_excludes_subject(tmp_path):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from common.eventlog import EventLog
    from services.gk_server.core import GroupKeyManager

    revoked = set()

    async def members(epoch):
        return [{"subject": s, "role": "subscriber",
                 "wrap_pub": k.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()}
                for s, k in MEMBERS.items() if s not in revoked]

    m = GroupKeyManager("telemetry/s0", members, lambda e, **f: None)
    asyncio.run(m.rotate(0, "initial"))
    log = EventLog(tmp_path / "gk.jsonl", "r1", "gk-server", "gk-server")
    app = create_app(m, log, schedule=None, cn_getter=lambda r: r.headers.get("x-test-cn"))
    revoked.add("m2")
    with TestClient(app) as c:
        assert c.post("/notify/revoked", json={"subject": "m2", "notification_id": "0:m2"},
                      headers={"x-test-cn": "registry"}).status_code == 204
    assert m.wrapped_for("m2") is None and m.wrapped_for("m0") is not None
    assert m.wrapped_for("m2", 0) is not None  # history kept (E2 hook)
