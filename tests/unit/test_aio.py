import asyncio
import time

from clients.aio import BackgroundLoop


def test_background_loop_runs_coroutines():
    bg = BackgroundLoop()
    bg.start()

    async def add(a, b):
        await asyncio.sleep(0.01)
        return a + b

    assert bg.run(add(2, 3), timeout=1) == 5
    bg.stop()


def test_background_loop_stop_cancels_pending_tasks():
    bg = BackgroundLoop()
    loop = bg.start()
    holder = {}

    async def spawn():
        holder["task"] = asyncio.get_running_loop().create_task(asyncio.sleep(3600))

    bg.run(spawn(), timeout=1)
    t0 = time.monotonic()
    bg.stop()
    assert time.monotonic() - t0 < 1.0
    assert holder["task"].cancelled()
    assert loop.is_closed()
