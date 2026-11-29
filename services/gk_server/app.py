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
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from sse_starlette.sse import EventSourceResponse

from common.config import RunConfig
from common.eventlog import EventLog
from common.kid import parse_kid
from services.gk_server.core import GroupKeyManager
from services.http import REGISTRY_URL, ServiceClient, client_cn
from services.rotation import rotate_until_done, run_schedule

REGISTRY_CN = "registry"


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
                emit("ctrl_bytes", direction="out", bytes=len(ev["data"].encode()), peer=cn,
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
    seen_notifications: set[str] = set()

    @app.post("/notify/revoked", status_code=204)
    async def notify_revoked(request: Request):
        """From the registry: rotate immediately, excluding the revoked member (spec §6.1).
        Once per notification_id, so a retried notification never makes two epochs."""
        cn = cn_getter(request)
        if cn != REGISTRY_CN:
            raise HTTPException(status_code=403)
        body = await request.body()
        log.emit("ctrl_bytes", direction="in", bytes=len(body), peer=cn, path="/notify/revoked")
        try:
            msg = json.loads(body)
            subject, nid = msg["subject"], str(msg["notification_id"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(status_code=400)
        duplicate = nid in seen_notifications
        seen_notifications.add(nid)
        log.emit("revocation_notified", subject=subject, notification_id=nid, duplicate=duplicate)
        if not duplicate:
            await rotate_until_done(lambda _epoch, reason: manager.rotate_next(reason), -1,
                                    "revocation", log.emit)
        return Response(status_code=204)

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
        log.emit("ctrl_bytes", direction="out", bytes=len(ev["data"].encode()), peer=cn,
                 path="/keys/{kid}")
        return Response(ev["data"], media_type="application/json")

    return app


def build_app(cfg: RunConfig, identity_dir: Path, log: EventLog) -> FastAPI:
    registry = ServiceClient(REGISTRY_URL, identity_dir, log.emit)

    async def members_source(epoch: int) -> list[dict]:
        return await registry.get_json(f"/members?epoch={epoch}")

    manager = GroupKeyManager(cfg.topic, members_source, log.emit)

    async def schedule(m: GroupKeyManager) -> None:
        await run_schedule(m.rotate, lambda: m.current_epoch, cfg, log.emit)

    return create_app(manager, log, schedule=schedule)
