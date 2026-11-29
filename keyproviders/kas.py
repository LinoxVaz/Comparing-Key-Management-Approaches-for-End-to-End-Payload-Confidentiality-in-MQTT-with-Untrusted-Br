"""Key Authorization Service (kas) key providers (spec §6.3).

Publisher: notified of new epochs over SSE (``/epochs/stream``), then fetches the epoch key
with ``POST /key``. It keeps using the previous key until a fetch succeeds.

Subscriber: no stream. On an unknown kid the shared pipeline calls ``get``, which sends
``POST /key {kid}``. The KAS asks the registry on every request. Keys are cached by kid for
``kas_cache_ttl_s`` (monotonic clock); after expiry the next message triggers a new request.
Authorization is decided at request time, so once the registry has recorded a revocation (P5)
that request is refused: this is the E1 cached-key effect, bounded by the TTL.
"""
from __future__ import annotations

import asyncio
import base64
import time
from pathlib import Path
from typing import Callable

import httpx
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common.wrap import unwrap_key
from keyproviders.base import KeyDenied, KeyUnavailable
from keyproviders.sse import follow_sse

Emit = Callable[..., None]


class KasKeyClient:
    """POST /key {kid} and unwrap the answer with our own wrapping key."""

    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit, client=None):
        if client is None:
            from services.http import ServiceClient
            client = ServiceClient(base_url, identity_dir, emit)
        self.client = client
        self._subject = subject
        self._emit = emit
        self._wrap_priv = load_pem_private_key((Path(identity_dir) / "wrap.key").read_bytes(), None)

    async def fetch(self, kid: str) -> bytes:
        try:
            data = await self.client.post_json("/key", {"kid": kid})
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 403:
                raise KeyDenied(kid) from exc
            raise KeyUnavailable(f"{kid}: HTTP {exc.response.status_code}") from exc
        except Exception as exc:
            raise KeyUnavailable(f"{kid}: {type(exc).__name__}") from exc
        try:
            blob = base64.b64decode(data["wrapped"])
            t = time.perf_counter_ns()
            key = unwrap_key(blob, self._wrap_priv, self._subject, kid)
            self._emit("crypto_op", op="unwrap", duration_ns=time.perf_counter_ns() - t,
                       bytes=len(blob))
            return key
        except Exception as exc:
            raise KeyUnavailable(f"{kid}: bad wrapped key") from exc

    async def aclose(self) -> None:
        await self.client.aclose()


class KasPublisherProvider:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit,
                 first_key_timeout_s: float = 30.0, client=None, retry_min_s: float = 0.2,
                 retry_max_s: float = 2.0) -> None:
        self._kas = KasKeyClient(subject, identity_dir, base_url, emit, client)
        self._emit = emit
        self._timeout = first_key_timeout_s
        self._retry = (retry_min_s, retry_max_s)
        self._epoch = -1          # epoch of the key in use
        self._target = -1         # newest epoch announced
        self._current: tuple[str, bytes] | None = None
        self._first = asyncio.Event()
        self._stream_task: asyncio.Task | None = None
        self._fetch_task: asyncio.Task | None = None

    async def _on_event(self, event: str, data: dict) -> None:
        if event != "epoch" or int(data["epoch"]) <= self._target:
            return
        self._target = int(data["epoch"])
        if self._fetch_task is not None:
            self._fetch_task.cancel()
        self._fetch_task = asyncio.get_running_loop().create_task(
            self._fetch_until_done(data["kid"], self._target))

    async def _fetch_until_done(self, kid: str, epoch: int) -> None:
        delay = self._retry[0]
        while True:
            try:
                key = await self._kas.fetch(kid)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # keep the old key; retry
                self._emit("key_fetch_failed", kid=kid, error=type(exc).__name__)
                await asyncio.sleep(delay)
                delay = min(delay * 2, self._retry[1])
                continue
            if epoch > self._epoch:
                self._epoch = epoch
                self._current = (kid, key)  # swapped as one tuple (atomic)
                self._emit("key_update", kid=kid, epoch=epoch)
            self._first.set()
            return

    async def start(self) -> None:
        self._stream_task = asyncio.get_running_loop().create_task(
            follow_sse(self._kas.client, "/epochs/stream", self._on_event, self._emit))
        try:
            await asyncio.wait_for(self._first.wait(), self._timeout)
        except asyncio.TimeoutError:
            self._emit("provider_start_timeout", timeout_s=self._timeout)

    def current(self, topic: str) -> tuple[str, bytes]:
        current = self._current
        if current is None:
            raise KeyUnavailable("no KAS epoch key fetched yet")
        return current

    async def stop(self) -> None:
        for task in (self._stream_task, self._fetch_task):
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        await self._kas.aclose()


class KasSubscriberProvider:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit,
                 cache_ttl_s: float, client=None, clock: Callable[[], float] = time.monotonic):
        self._kas = KasKeyClient(subject, identity_dir, base_url, emit, client)
        self._emit = emit
        self._ttl = cache_ttl_s
        self._clock = clock
        self._cache: dict[str, tuple[bytes, float]] = {}

    async def start(self) -> None:
        return None

    def cached(self, kid: str) -> bytes | None:
        entry = self._cache.get(kid)
        if entry is None:
            return None
        key, expires_at = entry
        if self._clock() >= expires_at:
            del self._cache[kid]
            self._emit("key_cache_expired", kid=kid)
            return None
        return key

    async def get(self, kid: str, topic: str) -> bytes:
        key = await self._kas.fetch(kid)
        self._cache[kid] = (key, self._clock() + self._ttl)
        return key

    async def stop(self) -> None:
        await self._kas.aclose()
