"""Static in-memory key provider for tests and crypto microbenchmarks (pre-loaded keys)."""
from __future__ import annotations

import asyncio

from keyproviders.base import KeyDenied, KeyUnavailable


class StaticKeyProvider:
    def __init__(self, keys: dict[str, bytes], current_kid: str | None = None,
                 denied: set[str] = frozenset(), delay_s: float = 0.0,
                 preloaded: bool = True) -> None:
        self._keys = dict(keys)
        self._current_kid = current_kid
        self._denied = set(denied)
        self._delay_s = delay_s
        self._cache: dict[str, bytes] = (
            {k: v for k, v in self._keys.items() if k not in self._denied} if preloaded else {})
        self.get_calls: list[str] = []

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    def current(self, topic: str) -> tuple[str, bytes]:
        if self._current_kid is None:
            raise KeyUnavailable("no current kid configured")
        return self._current_kid, self._keys[self._current_kid]

    def cached(self, kid: str) -> bytes | None:
        return self._cache.get(kid)

    async def get(self, kid: str, topic: str) -> bytes:
        self.get_calls.append(kid)
        if self._delay_s:
            await asyncio.sleep(self._delay_s)
        if kid in self._denied:
            raise KeyDenied(kid)
        if kid not in self._keys:
            raise KeyUnavailable(kid)
        self._cache[kid] = self._keys[kid]
        return self._keys[kid]
