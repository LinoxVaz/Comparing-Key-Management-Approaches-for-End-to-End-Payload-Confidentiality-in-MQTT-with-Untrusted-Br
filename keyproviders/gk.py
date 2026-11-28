"""Group Key (gk) key providers (spec §6.1).

Each client holds an mTLS SSE stream to gk-server and receives its own wrapped epoch key on
every rotation (push). It unwraps the key (X25519 + HKDF + AES-GCM), keeps it, and POSTs an
ack. If the stream drops, it reconnects. The server's first event is always the current state,
so a reconnect never leaves the client behind (spec §14).
"""
from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path
from typing import Callable

import httpx
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common.kid import parse_kid
from common.wrap import unwrap_key
from keyproviders.base import KeyDenied, KeyUnavailable

Emit = Callable[..., None]
OnKey = Callable[[str, int, bytes], None]
BACKOFF_MIN_S, BACKOFF_MAX_S = 0.2, 2.0


class GkClient:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit,
                 on_key: OnKey, client=None) -> None:
        if client is None:
            from services.http import ServiceClient
            client = ServiceClient(base_url, identity_dir, emit)
        self._client = client
        self._subject = subject
        self._emit = emit
        self._on_key = on_key
        self._wrap_priv = load_pem_private_key((Path(identity_dir) / "wrap.key").read_bytes(), None)
        self._first = asyncio.Event()
        self._task: asyncio.Task | None = None

    async def start(self, first_key_timeout_s: float) -> None:
        self._task = asyncio.get_running_loop().create_task(self._run())
        try:
            await asyncio.wait_for(self._first.wait(), first_key_timeout_s)
        except asyncio.TimeoutError:
            self._emit("provider_start_timeout", timeout_s=first_key_timeout_s)

    async def _run(self) -> None:
        delay = BACKOFF_MIN_S
        while True:
            try:
                async for event, data in self._client.stream_sse("/keys/stream"):
                    if event == "key":
                        await self.handle_event(json.loads(data))
                        delay = BACKOFF_MIN_S
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._emit("stream_error", error=type(exc).__name__)
            self._emit("stream_reconnect", delay_s=delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, BACKOFF_MAX_S)

    def _unwrap(self, kid: str, blob: bytes) -> bytes:
        t = time.perf_counter_ns()
        key = unwrap_key(blob, self._wrap_priv, self._subject, kid)
        self._emit("crypto_op", op="unwrap", duration_ns=time.perf_counter_ns() - t, bytes=len(blob))
        return key

    async def handle_event(self, data: dict) -> None:
        try:
            kid, epoch = data["kid"], int(data["epoch"])
            key = self._unwrap(kid, base64.b64decode(data["wrapped"]))
        except Exception as exc:
            self._emit("unwrap_failed", error=type(exc).__name__)
            return
        self._emit("key_update", kid=kid, epoch=epoch)
        self._on_key(kid, epoch, key)
        self._first.set()
        try:
            await self._client.post_json("/keys/ack", {"kid": kid})
        except Exception as exc:
            self._emit("ack_failed", kid=kid, error=type(exc).__name__)

    async def fetch(self, kid: str) -> bytes:
        try:
            data = await self._client.get_json(f"/keys/{kid}")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 403:
                raise KeyDenied(kid) from exc
            raise KeyUnavailable(kid) from exc
        except Exception as exc:
            raise KeyUnavailable(kid) from exc
        try:
            return self._unwrap(kid, base64.b64decode(data["wrapped"]))
        except Exception as exc:
            raise KeyUnavailable(kid) from exc

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        await self._client.aclose()


class GkPublisherProvider:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit,
                 first_key_timeout_s: float = 30.0, client=None) -> None:
        self._client = GkClient(subject, identity_dir, base_url, emit, self._on_key, client)
        self._timeout = first_key_timeout_s
        self._epoch = -1
        self._current: tuple[str, bytes] | None = None  # swapped as one tuple (atomic)

    def _on_key(self, kid: str, epoch: int, key: bytes) -> None:
        if epoch > self._epoch:
            self._epoch = epoch
            self._current = (kid, key)

    async def start(self) -> None:
        await self._client.start(self._timeout)

    def current(self, topic: str) -> tuple[str, bytes]:
        current = self._current
        if current is None:
            raise KeyUnavailable("no group key received yet")
        return current

    async def stop(self) -> None:
        await self._client.stop()


class GkSubscriberProvider:
    def __init__(self, subject: str, identity_dir: Path, base_url: str, emit: Emit,
                 first_key_timeout_s: float = 30.0, client=None) -> None:
        self._client = GkClient(subject, identity_dir, base_url, emit, self._on_key, client)
        self._timeout = first_key_timeout_s
        self._keys: dict[str, bytes] = {}
        self._max_epoch = -1
        self._waiters: dict[str, asyncio.Future] = {}

    def _on_key(self, kid: str, epoch: int, key: bytes) -> None:
        self._keys[kid] = key
        self._max_epoch = max(self._max_epoch, epoch)
        fut = self._waiters.pop(kid, None)
        if fut is not None and not fut.done():
            fut.set_result(key)
        # Waiters for epochs that were skipped (stream down across rotations, or coalesced
        # pushes) will never get a push: fetch those keys explicitly.
        for waiting_kid in [k for k in self._waiters if parse_kid(k).key_epoch <= self._max_epoch]:
            asyncio.get_running_loop().create_task(self._fetch_for_waiter(waiting_kid))

    async def _fetch_for_waiter(self, kid: str) -> None:
        fut = self._waiters.pop(kid, None)
        if fut is None or fut.done():
            return
        try:
            key = await self._client.fetch(kid)
        except Exception as exc:
            fut.set_exception(exc)
            return
        self._keys[kid] = key
        fut.set_result(key)

    async def start(self) -> None:
        await self._client.start(self._timeout)

    def cached(self, kid: str) -> bytes | None:
        return self._keys.get(kid)

    async def get(self, kid: str, topic: str) -> bytes:
        key = self._keys.get(kid)
        if key is not None:
            return key
        try:
            epoch = parse_kid(kid).key_epoch
        except ValueError as exc:
            raise KeyUnavailable(kid) from exc
        if epoch <= self._max_epoch:  # missed or historical epoch: ask explicitly
            key = await self._client.fetch(kid)
            self._keys[kid] = key
            return key
        fut = self._waiters.get(kid)
        if fut is None:
            fut = self._waiters[kid] = asyncio.get_running_loop().create_future()
        return await asyncio.shield(fut)

    async def stop(self) -> None:
        await self._client.stop()
