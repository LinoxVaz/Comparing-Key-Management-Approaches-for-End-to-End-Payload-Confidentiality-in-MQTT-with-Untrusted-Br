"""KeyProvider interfaces (spec §6): the only place approaches differ (fairness rule 1).

Extensions to the spec's protocols, identical for every approach:
- ``cached(kid)``: synchronous lookup that decides whether a message can be decrypted now or
  must wait in the pending-key buffer.
- ``stop()``: release connections at shutdown.

Contract every provider must keep (the shared pipeline relies on it):
- After ``get(kid, topic)`` returns a key, ``cached(kid)`` returns that key until the
  provider evicts it (TTL, revocation). This is what makes "one fetch per kid" hold.
- ``get`` must be a real coroutine: no blocking calls on the event loop, and it must not
  swallow ``asyncio.CancelledError``.
- The ``topic`` argument is the broker-supplied MQTT topic of the first queued message and is
  untrusted. Authorization decisions must use the topic inside the kid (``parse_kid``).
- The pipeline (not the provider) logs ``key_requested`` / ``key_received`` / ``key_denied``,
  so every approach is instrumented the same way.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable


class KeyUnavailable(Exception):
    """The key for this kid could not be obtained (yet)."""


class KeyDenied(Exception):
    """The key service refused to release this key (authorization decision)."""


@runtime_checkable
class PublisherKeyProvider(Protocol):
    async def start(self) -> None: ...

    def current(self, topic: str) -> tuple[str, bytes]:
        """Return (kid, 32-byte AES key) for the current epoch. Must not block on the network."""
        ...

    async def stop(self) -> None: ...


@runtime_checkable
class SubscriberKeyProvider(Protocol):
    async def start(self) -> None: ...

    def cached(self, kid: str) -> bytes | None:
        """Return the key if already held, else None. Never blocks."""
        ...

    async def get(self, kid: str, topic: str) -> bytes:
        """Return the AES key for kid, or raise KeyUnavailable / KeyDenied."""
        ...

    async def stop(self) -> None: ...
