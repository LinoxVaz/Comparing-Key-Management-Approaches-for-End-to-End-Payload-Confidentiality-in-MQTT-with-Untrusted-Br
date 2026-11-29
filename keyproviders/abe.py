"""CP-ABE (abe) key providers (spec §6.2).

Publisher: rotates its own DEK on the shared schedule. Each rotation encapsulates a random GT
element under ``(TELEMETRY and MV<member_version>)`` and publishes the signed ciphertext as a
retained message on ``keys/<topic>/<kid>`` *before* switching to the new kid. When the
authority announces a new member_version (revocation), the publisher rotates immediately.
No user keys are involved in periodic rotation.

Subscriber: holds AC17 user keys pushed by the authority (one per member_version). On an
unknown kid it fetches the retained key message, verifies the publisher's signature, rebuilds
the policy from the kid's member_version and decapsulates. A missing attribute is KeyDenied.
"""
from __future__ import annotations

import asyncio
import base64
import time
from pathlib import Path
from typing import Callable

from common import abe
from common.config import RunConfig
from common.kid import make_kid, parse_kid
from common.trust import PublisherTrust
from keyproviders.base import KeyDenied, KeyUnavailable
from keyproviders.sse import BACKOFF_MAX_S, BACKOFF_MIN_S, follow_sse
from services.rotation import rotate_until_done, run_schedule

Emit = Callable[..., None]
REJECTED_RETRY_S = 0.2


def key_topic(topic: str, kid: str) -> str:
    return f"keys/{topic}/{kid}"


def _service_client(base_url, identity_dir, emit, client):
    if client is not None:
        return client
    from services.http import ServiceClient
    return ServiceClient(base_url, identity_dir, emit)


async def _fetch_pk(client, emit: Emit):
    """Public parameters from the authority, retried with backoff: the authority may still be
    starting when clients come up (same backoff as the SSE follower)."""
    delay = BACKOFF_MIN_S
    while True:
        try:
            data = await client.get_json("/params")
            return abe.loads(base64.b64decode(data["pk"]))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            emit("params_fetch_failed", error=type(exc).__name__)
            await asyncio.sleep(delay)
            delay = min(delay * 2, BACKOFF_MAX_S)


class AbePublisherProvider:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit,
                 cfg: RunConfig, channel, sign_key, first_key_timeout_s: float = 30.0,
                 client=None) -> None:
        self._client = _service_client(base_url, identity_dir, emit, client)
        self._subject = subject
        self._emit = emit
        self._cfg = cfg
        self._channel = channel
        self._sign_key = sign_key
        self._timeout = first_key_timeout_s
        self._pk = None
        self._mv = 0
        self._epoch = -1
        self._current: tuple[str, bytes] | None = None
        self._first = asyncio.Event()
        self._lock = asyncio.Lock()
        self._tasks: list[asyncio.Task] = []

    async def _rotate(self, epoch: int, reason: str) -> bool:
        async with self._lock:
            if epoch <= self._epoch:
                return False
            mv, topic = self._mv, self._cfg.topic
            kid = make_kid("abe", topic, epoch, mv)
            self._emit("rotation_started", epoch=epoch, reason=reason, member_version=mv)
            t = time.perf_counter_ns()
            dek, ct = abe.encapsulate(self._pk, mv)
            ct_bytes = abe.ct_to_bytes(ct)
            self._emit("crypto_op", op="abe_encap", duration_ns=time.perf_counter_ns() - t,
                       bytes=len(ct_bytes), epoch=epoch, member_version=mv)
            msg = abe.sign_key_message(kid, ct_bytes, self._sign_key, self._subject, epoch)
            self._channel.publish_retained(key_topic(topic, kid), msg)  # before switching
            self._epoch = epoch
            self._current = (kid, dek)  # swapped as one tuple (atomic)
            self._emit("key_update", kid=kid, epoch=epoch, member_version=mv)
            self._first.set()
            return True

    async def _on_version(self, event: str, data: dict) -> None:
        mv = int(data["member_version"])
        if event != "version" or mv <= self._mv:
            return
        self._mv = mv
        # Revocation: re-encapsulate under the new policy immediately (spec §6.2).
        await rotate_until_done(self._rotate, self._epoch + 1, "revocation", self._emit)

    async def _bootstrap(self) -> None:
        self._pk = await _fetch_pk(self._client, self._emit)
        loop = asyncio.get_running_loop()
        self._tasks.append(loop.create_task(
            follow_sse(self._client, "/version/stream", self._on_version, self._emit)))
        await run_schedule(self._rotate, lambda: self._epoch, self._cfg, self._emit)

    async def start(self) -> None:
        self._tasks = [asyncio.get_running_loop().create_task(self._bootstrap())]
        try:
            await asyncio.wait_for(self._first.wait(), self._timeout)
        except asyncio.TimeoutError:
            self._emit("provider_start_timeout", timeout_s=self._timeout)

    def current(self, topic: str) -> tuple[str, bytes]:
        current = self._current
        if current is None:
            raise KeyUnavailable("no ABE epoch key yet")
        return current

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await self._client.aclose()


class AbeSubscriberProvider:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit, channel,
                 trust: PublisherTrust, first_key_timeout_s: float = 30.0, client=None) -> None:
        self._client = _service_client(base_url, identity_dir, emit, client)
        self._emit = emit
        self._channel = channel
        self._trust = trust
        self._timeout = first_key_timeout_s
        self._pk = None
        self._user_keys: dict[int, object] = {}
        self._known_mv = -1  # newest member_version announced, with or without a key for us
        self._first = asyncio.Event()
        self._key_arrived = asyncio.Condition()
        self._deks: dict[str, bytes] = {}
        self._task: asyncio.Task | None = None

    async def _on_userkey(self, event: str, data: dict) -> None:
        if event != "userkey":
            return
        mv = int(data["member_version"])
        self._known_mv = max(self._known_mv, mv)
        if data.get("key"):
            self._user_keys[mv] = abe.loads(base64.b64decode(data["key"]))
            self._emit("key_update", member_version=mv)
        else:  # revoked: no key for this version
            self._emit("member_version_without_key", member_version=mv)
        self._first.set()
        async with self._key_arrived:
            self._key_arrived.notify_all()

    async def _bootstrap(self) -> None:
        self._pk = await _fetch_pk(self._client, self._emit)
        await follow_sse(self._client, "/userkey/stream", self._on_userkey, self._emit)

    async def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self._bootstrap())
        try:
            await asyncio.wait_for(self._first.wait(), self._timeout)
        except asyncio.TimeoutError:
            self._emit("provider_start_timeout", timeout_s=self._timeout)

    def cached(self, kid: str) -> bytes | None:
        return self._deks.get(kid)

    async def _user_key_for(self, mv: int):
        """The user key for this member_version; if only a newer one exists, that one (which
        then fails the policy check). Waits for the authority's push otherwise."""
        async with self._key_arrived:
            await self._key_arrived.wait_for(
                lambda: self._known_mv >= mv or any(v >= mv for v in self._user_keys))
        if not self._user_keys:
            raise KeyUnavailable(f"no user key for MV{mv}")
        return self._user_keys.get(mv) or self._user_keys[max(self._user_keys)]

    async def get(self, kid: str, topic: str) -> bytes:
        try:
            k = parse_kid(kid)
        except ValueError as exc:
            raise KeyUnavailable(kid) from exc
        if k.approach != "abe" or self._pk is None:
            raise KeyUnavailable(kid)
        user_key = await self._user_key_for(k.member_version)
        while True:  # a forged or replaced retained message is ignored, never used
            data = await self._channel.fetch_retained(key_topic(k.topic, kid))
            try:
                ct_bytes = abe.open_key_message(data, self._trust, kid)
                break
            except ValueError as exc:
                self._emit("key_message_rejected", kid=kid, error=str(exc)[:80])
                await asyncio.sleep(REJECTED_RETRY_S)
        try:
            ct = abe.ct_from_bytes(ct_bytes, k.member_version)  # parsing is not decapsulation
        except Exception as exc:
            raise KeyUnavailable(kid) from exc
        t = time.perf_counter_ns()
        outcome = "ok"
        try:
            dek = abe.decapsulate(self._pk, user_key, ct, k.member_version)
        except abe.AbeDenied as exc:
            outcome = "denied"
            raise KeyDenied(kid) from exc
        except Exception as exc:
            outcome = "error"
            raise KeyUnavailable(kid) from exc
        finally:
            self._emit("crypto_op", op="abe_decap", duration_ns=time.perf_counter_ns() - t,
                       bytes=len(ct_bytes), member_version=k.member_version, outcome=outcome)
        self._deks[kid] = dek
        return dek

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        await self._client.aclose()
