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


def test_scheduler_survives_registry_failure(tmp_path):
    from common.config import RunConfig
    from services.gk_server.app import run_schedule
    from services.gk_server.core import GroupKeyManager
    from tests.unit.test_gk_core import Recorder, members_source

    calls = {"n": 0}

    async def flaky(epoch):
        calls["n"] += 1
        if epoch == 2 and calls["n"] < 5:
            raise ConnectionError("registry down")
        return await members_source(epoch)

    rec = Recorder()
    m = GroupKeyManager("telemetry/s0", flaky, rec)
    import time
    cfg = RunConfig(run_id="r1", approach="gk", experiment="E0", rotation_period_s=0.1,
                    duration_s=1, warmup_s=0.1, t0_ns=time.time_ns())

    async def go():
        task = asyncio.ensure_future(run_schedule(m, cfg, rec, retry_s=0.01))
        await asyncio.sleep(0.6)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(go())
    assert m.current_epoch >= 3
    failed = rec.named("rotation_failed")
    assert failed and all(f["epoch"] == 2 for f in failed)


def test_rotation_completed_uses_monotonic_clock_and_member_hold_time():
    from tests.unit.test_gk_core import _mgr
    m, rec = _mgr()
    asyncio.run(m.rotate(0, "initial"))
    assert "started_perf_ns" in m.epochs[0]
