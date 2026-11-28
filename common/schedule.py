"""Publication timing (spec §8, §14): absolute deadlines t0 + k/rate, never sleep(1/rate)."""
from __future__ import annotations

import time

_SPIN_NS = 2_000_000  # spin for the last 2 ms before t0


def wait_until_wall_ns(t0_ns: int) -> None:
    while True:
        remaining = t0_ns - time.time_ns()
        if remaining <= 0:
            return
        if remaining > _SPIN_NS:
            time.sleep((remaining - _SPIN_NS) / 1e9)


class Deadlines:
    """Deadline k is at offset k / rate_hz from the t0 anchor."""

    def __init__(self, rate_hz: float, duration_s: float) -> None:
        self.rate_hz = rate_hz
        self.period_s = 1.0 / rate_hz
        self.count = round(rate_hz * duration_s)

    def offset_s(self, k: int) -> float:
        return k / self.rate_hz

    def next_due(self, elapsed_s: float, k: int) -> tuple[int, int]:
        """Return (k_to_publish, skipped). Deadlines more than one period in the past are
        skipped so a late start never turns into a burst."""
        start = k
        while k < self.count and elapsed_s - self.offset_s(k) > self.period_s:
            k += 1
        return k, k - start
