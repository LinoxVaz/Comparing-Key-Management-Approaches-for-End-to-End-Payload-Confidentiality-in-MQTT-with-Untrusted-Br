"""gk-server HTTP API (mTLS; the caller is the client-certificate CN).

GET  /keys/stream  SSE. The first event is the caller's wrapped key for the current epoch
                   (reconnect = fetch current state, spec §14), then one event per rotation.
POST /keys/ack     {kid}: the member unwrapped the key.
GET  /keys/{kid}   wrapped key for a past or missed epoch, if the caller was a member.
"""
from __future__ import annotations

import asyncio
import base64
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from sse_starlette.sse import EventSourceResponse

from common.config import RunConfig
from common.eventlog import EventLog
from common.kid import parse_kid
from services.gk_server.core import GroupKeyManager
from services.http import REGISTRY_URL, ServiceClient, client_cn


def _event(kid: str, epoch: int, blob: bytes) -> dict:
    return {"event": "key", "data": json.dumps(
        {"kid": kid, "epoch": epoch, "wrapped": base64.b64encode(blob).decode()})}


async def stream_events(manager: GroupKeyManager, cn: str, emit):
    last_sent = -1
    while True:
        epoch = manager.current_epoch
        if epoch > last_sent:
            w = manager.wrapped_for(cn, epoch)
            last_sent = epoch
            if w is not None:
                ev = _event(w[0], epoch, w[1])
                emit("ctrl_bytes", direction="out", bytes=len(ev["data"]), peer=cn,
                     path="/keys/stream", epoch=epoch)
                yield ev
        async with manager.changed:
            await manager.changed.wait_for(lambda: manager.current_epoch > last_sent)


def create_app(manager: GroupKeyManager, log: EventLog, schedule=None,
               cn_getter=client_cn) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        log.start()
        log.emit("started")
        task = asyncio.create_task(schedule(manager)) if schedule else None
        yield
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        log.emit("stopped")
        log.close()

    app = FastAPI(lifespan=lifespan)

    @app.get("/keys/stream")
    async def keys_stream(request: Request):
        cn = cn_getter(request)
        if cn is None or not manager.ever_member(cn):
            raise HTTPException(status_code=403)
        return EventSourceResponse(stream_events(manager, cn, log.emit))

    @app.post("/keys/ack", status_code=204)
    async def keys_ack(request: Request):
        cn = cn_getter(request)
        body = await request.body()
        log.emit("ctrl_bytes", direction="in", bytes=len(body), peer=cn, path="/keys/ack")
        try:
            kid = json.loads(body)["kid"]
        except (ValueError, KeyError, TypeError):
            raise HTTPException(status_code=400)
        manager.ack(cn, kid)
        return Response(status_code=204)

    @app.get("/keys/{kid:path}")
    async def key_by_kid(request: Request, kid: str):
        cn = cn_getter(request)
        try:
            epoch = parse_kid(kid).key_epoch
        except ValueError:
            raise HTTPException(status_code=400)
        if epoch not in manager.epochs:
            raise HTTPException(status_code=404)
        w = manager.wrapped_for(cn, epoch)
        if w is None or w[0] != kid:
            raise HTTPException(status_code=403)
        ev = _event(w[0], epoch, w[1])
        log.emit("ctrl_bytes", direction="out", bytes=len(ev["data"]), peer=cn,
                 path="/keys/{kid}")
        return Response(ev["data"], media_type="application/json")

    return app


async def _rotate_until_done(manager: GroupKeyManager, epoch: int, reason: str, emit,
                             retry_s: float) -> None:
    """Retry a rotation until it succeeds; every failure is logged (never silent)."""
    while True:
        try:
            await manager.rotate(epoch, reason)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            emit("rotation_failed", epoch=epoch, reason=reason, error=type(exc).__name__)
            await asyncio.sleep(retry_s)


async def run_schedule(manager: GroupKeyManager, cfg: RunConfig, emit,
                       retry_s: float = 0.5) -> None:
    """Epoch 0 at start-up, then one rotation per tick t0 + k*period. Ticks already in the
    past (after a stall) are skipped and logged, never fired back-to-back."""
    await _rotate_until_done(manager, 0, "initial", emit, retry_s)
    period_ns = int(cfg.rotation_period_s * 1e9)
    k = 1
    while True:
        due_ns = cfg.t0_ns + k * period_ns
        await asyncio.sleep(max(0.0, (due_ns - time.time_ns()) / 1e9))
        await _rotate_until_done(manager, manager.current_epoch + 1, "periodic", emit, retry_s)
        next_k = max(k + 1, (time.time_ns() - cfg.t0_ns) // period_ns + 1)
        if next_k > k + 1:
            emit("rotation_ticks_skipped", count=next_k - k - 1)
        k = next_k


def build_app(cfg: RunConfig, identity_dir: Path, log: EventLog) -> FastAPI:
    registry = ServiceClient(REGISTRY_URL, identity_dir, log.emit)

    async def members_source(epoch: int) -> list[dict]:
        return await registry.get_json(f"/members?epoch={epoch}")

    manager = GroupKeyManager(cfg.topic, members_source, log.emit)

    async def schedule(m: GroupKeyManager) -> None:
        await run_schedule(m, cfg, log.emit)

    return create_app(manager, log, schedule=schedule)
