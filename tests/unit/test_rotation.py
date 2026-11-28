import asyncio


def test_scheduler_survives_registry_failure(tmp_path):
    from common.config import RunConfig
    from services.rotation import run_schedule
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
        task = asyncio.ensure_future(run_schedule(m.rotate, lambda: m.current_epoch, cfg, rec, retry_s=0.01))
        await asyncio.sleep(0.6)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(go())
    assert m.current_epoch >= 3
    failed = rec.named("rotation_failed")
    assert failed and all(f["epoch"] == 2 for f in failed)
