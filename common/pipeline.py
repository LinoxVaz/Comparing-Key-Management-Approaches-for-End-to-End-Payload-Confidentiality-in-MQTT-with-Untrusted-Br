"""The single payload pipeline (fairness rule 1).

Approaches differ only through KeyProviders. Every received message ends in exactly one
``Accepted`` or ``Rejected`` delivered through ``on_result``.

Protected receive order (spec §7.1):
  1. decode + verify the Sign1 with the CA-issued publisher key   -> malformed / unknown_publisher / bad_signature
  2. per-publisher replay window (only after the signature holds) -> replay
  3. key for the kid: cached, or wait in the pending-key buffer   -> key_unavailable / key_denied
  4. decrypt with the topic as AAD, then parse the telemetry      -> decrypt_failed / malformed
``tls_only`` uses the plaintext pair: same JSON, same events, no COSE (spec §7.3).
"""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from common.config import RunConfig
from common.envelope import (
    TELEMETRY_TYPE,
    BadSignature,
    DecryptFailed,
    Malformed,
    SignedMessage,
    decrypt,
    open_encrypted,
    open_signed,
    seal,
    verify,
)
from common.replay import ReplayGuard
from common.telemetry import parse_payload
from common.trust import PublisherTrust
from keyproviders.base import KeyDenied, PublisherKeyProvider, SubscriberKeyProvider

REJECT_REASONS = ("bad_signature", "unknown_publisher", "replay", "key_unavailable",
                  "key_denied", "decrypt_failed", "malformed")
Emit = Callable[..., None]


@dataclass(frozen=True)
class Accepted:
    msg_id: str
    seq: int
    publisher_id: str
    kid: str | None = None
    wait_ns: int | None = None


@dataclass(frozen=True)
class Rejected:
    reason: str
    seq: int | None = None
    publisher_id: str | None = None
    kid: str | None = None

    def __post_init__(self) -> None:
        if self.reason not in REJECT_REASONS:
            raise ValueError(f"unknown rejection reason {self.reason!r}")


OnResult = Callable[[Accepted | Rejected], None]


@dataclass(frozen=True)
class RoleContext:
    container: str
    logical_id: str
    identity_dir: Path
    emit: Emit
    channel: object | None = None  # clients.keychannel.KeyChannel, bound to the MQTT connection


# ---------------------------------------------------------------------------
# tls_only
# ---------------------------------------------------------------------------
class PlaintextSender:
    provider = None

    def protect(self, topic: str, seq: int, plaintext: bytes) -> bytes:
        return plaintext


class PlaintextReceiver:
    publisher_id = "publisher"
    provider = None

    def __init__(self, on_result: OnResult) -> None:
        self._on_result = on_result

    async def receive(self, topic: str, data: bytes) -> None:
        try:
            p = parse_payload(data)
            result = Accepted(msg_id=str(p["msg_id"]), seq=int(p["seq"]),
                              publisher_id=self.publisher_id)
        except Exception:
            result = Rejected("malformed")
        self._on_result(result)

    async def drain(self) -> None:
        return None


# ---------------------------------------------------------------------------
# Protected (gk, abe, kas)
# ---------------------------------------------------------------------------
class ProtectedSender:
    def __init__(self, provider: PublisherKeyProvider, sign_key: Ed25519PrivateKey,
                 publisher_id: str, emit: Emit) -> None:
        self.provider = provider
        self._sign_key = sign_key
        self._publisher_id = publisher_id
        self._emit = emit

    def protect(self, topic: str, seq: int, plaintext: bytes) -> bytes:
        kid, key = self.provider.current(topic)
        timings: dict = {}
        data = seal(key, kid, topic, plaintext, self._sign_key, self._publisher_id, seq,
                    time.time_ns(), timings=timings)
        self._emit("crypto_op", op="encrypt", duration_ns=timings["encrypt"], bytes=len(plaintext))
        self._emit("crypto_op", op="sign", duration_ns=timings["sign"], bytes=len(data))
        return data


@dataclass
class _Pending:
    topic: str
    signed: SignedMessage
    kid: str
    enc0: object
    enqueued_ns: int


class ProtectedReceiver:
    def __init__(self, provider: SubscriberKeyProvider, trust: PublisherTrust,
                 replay: ReplayGuard, on_result: OnResult, emit: Emit, pending_limit: int,
                 key_wait_timeout_s: float, denial_backoff_s: float = 1.0) -> None:
        self.provider = provider
        self._trust = trust
        self._replay = replay
        self._on_result = on_result
        self._emit = emit
        self._pending_limit = pending_limit
        self._timeout = key_wait_timeout_s
        self._pending: OrderedDict[str, list[_Pending]] = OrderedDict()
        self._pending_count = 0
        self._tasks: set[asyncio.Task] = set()
        # Denial backoff (shared by every approach): after key_denied for a kid, further
        # messages for it are rejected without asking the key service again for a while, so a
        # refused client does not turn into one key request per message.
        self._denial_backoff_s = denial_backoff_s
        self._denied_until: dict[str, float] = {}

    async def receive(self, topic: str, data: bytes) -> None:
        try:
            self._receive(topic, data)
        except Exception:  # fail closed: never let a message vanish or be accepted by accident
            self._on_result(Rejected("malformed"))

    def _receive(self, topic: str, data: bytes) -> None:
        try:
            signed = open_signed(data)
        except Malformed:
            return self._on_result(Rejected("malformed"))
        ids = {"seq": signed.seq, "publisher_id": signed.publisher_id}

        public_key = self._trust.get(signed.publisher_id)
        if public_key is None:
            return self._on_result(Rejected("unknown_publisher", **ids))

        t0 = time.perf_counter_ns()
        try:
            verify(signed, public_key)
        except Exception:  # BadSignature, or anything unexpected inside verification
            return self._on_result(Rejected("bad_signature", **ids))
        finally:
            self._emit("crypto_op", op="verify", duration_ns=time.perf_counter_ns() - t0,
                       bytes=len(data))

        # Only telemetry goes further: a signed key message replayed onto a telemetry topic
        # must not burn a seq in the replay window (domain separation).
        if signed.msg_type != TELEMETRY_TYPE:
            return self._on_result(Rejected("malformed", **ids))

        if not self._replay.check_and_mark(signed.publisher_id, signed.seq):
            return self._on_result(Rejected("replay", **ids))

        try:
            kid, enc0 = open_encrypted(signed.payload)
        except Malformed:
            return self._on_result(Rejected("malformed", **ids))

        if time.monotonic() < self._denied_until.get(kid, 0.0):
            return self._on_result(Rejected("key_denied", signed.seq, signed.publisher_id, kid))
        pending = _Pending(topic, signed, kid, enc0, time.perf_counter_ns())
        if kid in self._pending:  # a fetch is in flight: queue behind it, never overtake
            return self._buffer(pending)
        key = self.provider.cached(kid)
        if key is not None:
            return self._deliver(topic, signed, kid, enc0, key, wait_ns=None)
        self._buffer(pending)

    def _buffer(self, item: _Pending) -> None:
        if self._pending_count >= self._pending_limit:
            return self._on_result(Rejected("key_unavailable", item.signed.seq,
                                            item.signed.publisher_id, item.kid))
        queue = self._pending.get(item.kid)
        self._pending_count += 1
        if queue is not None:
            queue.append(item)
            return None
        self._pending[item.kid] = [item]
        task = asyncio.get_running_loop().create_task(self._fetch(item.kid, item.topic))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return None

    async def _fetch(self, kid: str, topic: str) -> None:
        # key_* events are emitted here, in the shared pipeline, so every approach is
        # instrumented identically (fairness rule 1).
        self._emit("key_requested", kid=kid)
        t0 = time.perf_counter_ns()
        try:
            key = await asyncio.wait_for(self.provider.get(kid, topic), self._timeout)
            outcome = None
            self._emit("key_received", kid=kid, duration_ns=time.perf_counter_ns() - t0)
        except KeyDenied:
            key, outcome = None, "key_denied"
            self._emit("key_denied", kid=kid, duration_ns=time.perf_counter_ns() - t0)
        except asyncio.CancelledError:  # shutdown: fail the queue closed, then propagate
            self._release(kid, None, "key_unavailable")
            raise
        except Exception as exc:  # KeyUnavailable, timeout, or any provider failure
            key, outcome = None, "key_unavailable"
            self._emit("key_request_failed", kid=kid, error=type(exc).__name__,
                       duration_ns=time.perf_counter_ns() - t0)
        self._release(kid, key, outcome)

    def _release(self, kid: str, key: bytes | None, outcome: str | None) -> None:
        if outcome == "key_denied":
            self._denied_until[kid] = time.monotonic() + self._denial_backoff_s
        queue = self._pending.pop(kid, [])
        self._pending_count -= len(queue)
        for item in queue:
            wait_ns = time.perf_counter_ns() - item.enqueued_ns
            self._emit("buffered", kid=kid, seq=item.signed.seq, wait_ns=wait_ns,
                       outcome=outcome or "released")
            if key is None:
                self._on_result(Rejected(outcome, item.signed.seq, item.signed.publisher_id, kid))
                continue
            try:
                self._deliver(item.topic, item.signed, kid, item.enc0, key, wait_ns)
            except Exception:
                self._on_result(Rejected("decrypt_failed", item.signed.seq,
                                         item.signed.publisher_id, kid))

    def _deliver(self, topic: str, signed: SignedMessage, kid: str, enc0, key: bytes,
                 wait_ns: int | None) -> None:
        ids = {"seq": signed.seq, "publisher_id": signed.publisher_id, "kid": kid}
        t0 = time.perf_counter_ns()
        try:
            plaintext = decrypt(enc0, key, topic)
        except DecryptFailed:
            return self._on_result(Rejected("decrypt_failed", **ids))
        finally:
            self._emit("crypto_op", op="decrypt", duration_ns=time.perf_counter_ns() - t0,
                       bytes=len(signed.payload))
        try:
            p = parse_payload(plaintext)
            msg_id = str(p["msg_id"])
        except (ValueError, KeyError, TypeError):
            return self._on_result(Rejected("malformed", **ids))
        self._on_result(Accepted(msg_id, signed.seq, signed.publisher_id, kid, wait_ns))
        return None

    async def drain(self) -> None:
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)


# ---------------------------------------------------------------------------
# Factories: the only place that knows which approach is active
# ---------------------------------------------------------------------------
PUBLISHERS_DIR_DEFAULT = "/pki/publishers"


def _first_key_timeout_s(cfg: RunConfig) -> float:
    # Wait for the first key until shortly after t0; later keys arrive by push.
    if cfg.t0_ns is None:
        return 30.0
    return max(10.0, (cfg.t0_ns - time.time_ns()) / 1e9 + 5.0)


def _sign_key(ctx: RoleContext):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    return load_pem_private_key((ctx.identity_dir / "sign.key").read_bytes(), None)


def _protected_sender(ctx: RoleContext, provider) -> ProtectedSender:
    return ProtectedSender(provider, _sign_key(ctx), ctx.logical_id, ctx.emit)


def _trust(ctx: RoleContext) -> PublisherTrust:
    import os

    return PublisherTrust.from_dir(Path(os.environ.get("PUBLISHERS_DIR", PUBLISHERS_DIR_DEFAULT)),
                                   ctx.identity_dir / "ca.crt")


def _protected_receiver(cfg: RunConfig, ctx: RoleContext, provider, on_result: OnResult,
                        trust: PublisherTrust | None = None):
    trust = trust or _trust(ctx)
    return ProtectedReceiver(provider, trust, ReplayGuard(cfg.replay_window), on_result,
                             ctx.emit, cfg.pending_buffer, cfg.key_wait_timeout_s,
                             denial_backoff_s=cfg.denial_backoff_s)


def make_sender(cfg: RunConfig, ctx: RoleContext):
    """Identical envelope, signing and pipeline for every approach; only the provider differs."""
    timeout = _first_key_timeout_s(cfg)
    if cfg.approach == "tls_only":
        return PlaintextSender()
    if cfg.approach == "gk":
        from keyproviders.gk import GkPublisherProvider
        from services.http import GK_URL
        return _protected_sender(ctx, GkPublisherProvider(
            ctx.logical_id, ctx.identity_dir, GK_URL, ctx.emit, first_key_timeout_s=timeout))
    if cfg.approach == "kas":
        from keyproviders.kas import KasPublisherProvider
        from services.http import KAS_URL
        return _protected_sender(ctx, KasPublisherProvider(
            ctx.logical_id, ctx.identity_dir, KAS_URL, ctx.emit, first_key_timeout_s=timeout))
    if cfg.approach == "abe":
        from keyproviders.abe import AbePublisherProvider
        from services.http import ABE_URL
        sign_key = _sign_key(ctx)  # also signs the retained key messages
        return ProtectedSender(AbePublisherProvider(
            ctx.logical_id, ctx.identity_dir, ABE_URL, ctx.emit, cfg, ctx.channel, sign_key,
            first_key_timeout_s=timeout), sign_key, ctx.logical_id, ctx.emit)
    raise NotImplementedError(f"approach {cfg.approach!r} arrives in a later phase")


def make_receiver(cfg: RunConfig, ctx: RoleContext, on_result: OnResult):
    if cfg.approach == "tls_only":
        return PlaintextReceiver(on_result)
    if cfg.approach == "gk":
        from keyproviders.gk import GkSubscriberProvider
        from services.http import GK_URL
        return _protected_receiver(cfg, ctx, GkSubscriberProvider(
            ctx.logical_id, ctx.identity_dir, GK_URL, ctx.emit,
            first_key_timeout_s=_first_key_timeout_s(cfg)), on_result)
    if cfg.approach == "kas":
        from keyproviders.kas import KasSubscriberProvider
        from services.http import KAS_URL
        return _protected_receiver(cfg, ctx, KasSubscriberProvider(
            ctx.logical_id, ctx.identity_dir, KAS_URL, ctx.emit,
            cache_ttl_s=cfg.kas_cache_ttl_s), on_result)
    if cfg.approach == "abe":
        from keyproviders.abe import AbeSubscriberProvider
        from services.http import ABE_URL
        trust = _trust(ctx)  # also verifies the retained key messages
        return _protected_receiver(cfg, ctx, AbeSubscriberProvider(
            ctx.logical_id, ctx.identity_dir, ABE_URL, ctx.emit, ctx.channel, trust,
            first_key_timeout_s=_first_key_timeout_s(cfg)), on_result, trust)
    raise NotImplementedError(f"approach {cfg.approach!r} arrives in a later phase")
