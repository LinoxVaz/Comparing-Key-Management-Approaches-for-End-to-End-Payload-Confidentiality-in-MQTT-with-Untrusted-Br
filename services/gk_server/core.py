"""Group-key server state (spec §6.1).

At each rotation: generate a random 32-byte epoch key and wrap it for every authorized member
(including the publisher). Wrapped keys are pushed over SSE (see app.py). Every epoch is kept
(E2 hook). Rotation is idempotent on the target epoch: a duplicate request for an epoch that
already exists does nothing (spec §14).
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Awaitable, Callable

from cryptography.hazmat.primitives.serialization import load_pem_public_key

from common.kid import make_kid, parse_kid
from common.wrap import wrap_key

MembersSource = Callable[[int], Awaitable[list[dict]]]
Emit = Callable[..., None]


class GroupKeyManager:
    def __init__(self, topic: str, members_source: MembersSource, emit: Emit) -> None:
        self.topic = topic
        self._members_source = members_source
        self._emit = emit
        self.current_epoch = -1
        self.epochs: dict[int, dict] = {}
        self.changed = asyncio.Condition()
        self._lock = asyncio.Lock()

    async def rotate(self, target_epoch: int, reason: str) -> bool:
        async with self._lock:
            return await self._rotate_locked(target_epoch, reason)

    async def rotate_next(self, reason: str) -> bool:
        """Rotate to current_epoch + 1, with the target read *under the lock*: a revocation
        that arrives while a periodic rotation is still fetching members gets its own, later
        epoch (whose member list already excludes the subject) instead of being swallowed."""
        async with self._lock:
            return await self._rotate_locked(self.current_epoch + 1, reason)

    async def _rotate_locked(self, target_epoch: int, reason: str) -> bool:
        if target_epoch <= self.current_epoch:
            return False
        started_perf_ns = time.perf_counter_ns()
        self._emit("rotation_started", epoch=target_epoch, reason=reason)
        t = time.perf_counter_ns()
        dek = os.urandom(32)
        self._emit("crypto_op", op="dek_gen", duration_ns=time.perf_counter_ns() - t, bytes=32)

        members = await self._members_source(target_epoch)
        kid = make_kid("gk", self.topic, target_epoch, 0)
        wrapped: dict[str, bytes] = {}
        wrap_total_ns = 0
        for m in members:
            pub = load_pem_public_key(m["wrap_pub"].encode())
            t = time.perf_counter_ns()
            blob = wrap_key(dek, pub, m["subject"], kid)
            dt = time.perf_counter_ns() - t
            wrap_total_ns += dt
            wrapped[m["subject"]] = blob
            self._emit("crypto_op", op="wrap", duration_ns=dt, bytes=len(blob),
                       subject=m["subject"], epoch=target_epoch)
        self._emit("rotation_wrapped", epoch=target_epoch, n=len(wrapped),
                   duration_ns=wrap_total_ns, bytes=sum(map(len, wrapped.values())))

        self.epochs[target_epoch] = {
            "kid": kid, "dek": dek, "wrapped": wrapped, "members": set(wrapped),
            "acked": set(), "started_perf_ns": started_perf_ns, "completed": False,
            "reason": reason,
        }
        self.current_epoch = target_epoch
        async with self.changed:
            self.changed.notify_all()
        return True

    def wrapped_for(self, subject: str, epoch: int | None = None) -> tuple[str, bytes] | None:
        ep = self.epochs.get(self.current_epoch if epoch is None else epoch)
        if ep is None or subject not in ep["wrapped"]:
            return None
        return ep["kid"], ep["wrapped"][subject]

    def ever_member(self, subject: str) -> bool:
        return any(subject in ep["members"] for ep in self.epochs.values())

    def ack(self, subject: str, kid: str) -> None:
        try:
            epoch = parse_kid(kid).key_epoch
        except ValueError:
            return
        ep = self.epochs.get(epoch)
        if ep is None or ep["kid"] != kid or subject not in ep["members"] or subject in ep["acked"]:
            return
        ep["acked"].add(subject)
        if not ep["completed"] and ep["acked"] == ep["members"]:
            ep["completed"] = True
            self._emit("rotation_completed", epoch=epoch, n=len(ep["members"]),
                       duration_ns=time.perf_counter_ns() - ep["started_perf_ns"])
