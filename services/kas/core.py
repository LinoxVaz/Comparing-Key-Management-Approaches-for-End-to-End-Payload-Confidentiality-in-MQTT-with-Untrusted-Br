"""Key Authorization Service state (spec §6.3): per-epoch DEKs with the full history kept.

The KAS owns the epoch keys. Rotation is idempotent on the target epoch (same as GK). Access to
any kid is decided per request through the registry (see app.py), never here.
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Callable

from common.kid import make_kid, parse_kid

Emit = Callable[..., None]
APPROACH = "kas"


class KeyStore:
    def __init__(self, topic: str, emit: Emit) -> None:
        self.topic = topic
        self._emit = emit
        self.current_epoch = -1
        self.epochs: dict[int, dict] = {}
        self.changed = asyncio.Condition()
        self._lock = asyncio.Lock()

    def kid_for(self, epoch: int) -> str:
        return make_kid(APPROACH, self.topic, epoch, 0)

    async def rotate(self, target_epoch: int, reason: str) -> bool:
        async with self._lock:
            if target_epoch <= self.current_epoch:
                return False
            t_start = time.perf_counter_ns()
            self._emit("rotation_started", epoch=target_epoch, reason=reason)
            t = time.perf_counter_ns()
            dek = os.urandom(32)
            self._emit("crypto_op", op="dek_gen", duration_ns=time.perf_counter_ns() - t, bytes=32)
            self.epochs[target_epoch] = {"kid": self.kid_for(target_epoch), "dek": dek,
                                         "created_perf_ns": time.perf_counter_ns(),
                                         "reason": reason}
            self.current_epoch = target_epoch
            self._emit("epoch_created", epoch=target_epoch, reason=reason,
                       duration_ns=time.perf_counter_ns() - t_start)
        async with self.changed:
            self.changed.notify_all()
        return True

    def lookup(self, kid: str) -> tuple[int, bytes] | None:
        try:
            k = parse_kid(kid)
        except ValueError:
            return None
        if k.approach != APPROACH or k.topic != self.topic or k.member_version != 0:
            return None
        ep = self.epochs.get(k.key_epoch)
        return None if ep is None else (k.key_epoch, ep["dek"])
