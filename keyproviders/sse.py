"""SSE follow-and-reconnect loop shared by every push-notified key provider (GK, KAS
publisher, and from P4 the ABE publisher), so all approaches reconnect identically.

If the stream drops, reconnect with backoff; the servers send the current state as the first
event of every stream, so a reconnect never leaves the client behind (spec §14).
"""
from __future__ import annotations

import asyncio
import json
from typing import Awaitable, Callable

BACKOFF_MIN_S, BACKOFF_MAX_S = 0.2, 2.0
Handle = Callable[[str, dict], Awaitable[None]]


async def follow_sse(client, path: str, handle: Handle, emit: Callable[..., None]) -> None:
    delay = BACKOFF_MIN_S
    while True:
        try:
            async for event, data in client.stream_sse(path):
                await handle(event, json.loads(data))
                delay = BACKOFF_MIN_S
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            emit("stream_error", path=path, error=type(exc).__name__)
        emit("stream_reconnect", path=path, delay_s=delay)
        await asyncio.sleep(delay)
        delay = min(delay * 2, BACKOFF_MAX_S)
