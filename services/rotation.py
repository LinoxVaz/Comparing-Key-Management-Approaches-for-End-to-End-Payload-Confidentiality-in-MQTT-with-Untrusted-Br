"""Rotation scheduler shared by every key service (fairness rule 1).

Epoch 0 at start-up (before t0, so the publisher has a key at t0), then one rotation per tick
``t0 + k * rotation_period_s``. A failed rotation is retried and logged (never silent); ticks
that fell into the past during a stall are skipped and logged, never fired back-to-back.
"""
from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable

from common.config import RunConfig

Rotate = Callable[[int, str], Awaitable[bool]]
Emit = Callable[..., None]


async def rotate_until_done(rotate: Rotate, epoch: int, reason: str, emit: Emit,
                            retry_s: float = 0.5) -> None:
    while True:
        try:
            await rotate(epoch, reason)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            emit("rotation_failed", epoch=epoch, reason=reason, error=type(exc).__name__)
            await asyncio.sleep(retry_s)


async def run_schedule(rotate: Rotate, current_epoch: Callable[[], int], cfg: RunConfig,
                       emit: Emit, retry_s: float = 0.5) -> None:
    await rotate_until_done(rotate, 0, "initial", emit, retry_s)
    period_ns = int(cfg.rotation_period_s * 1e9)
    k = 1
    while True:
        due_ns = cfg.t0_ns + k * period_ns
        await asyncio.sleep(max(0.0, (due_ns - time.time_ns()) / 1e9))
        await rotate_until_done(rotate, current_epoch() + 1, "periodic", emit, retry_s)
        next_k = max(k + 1, (time.time_ns() - cfg.t0_ns) // period_ns + 1)
        if next_k > k + 1:
            emit("rotation_ticks_skipped", count=next_k - k - 1)
        k = next_k
