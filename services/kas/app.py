"""KAS HTTP API (mTLS; the caller is the client-certificate CN). Spec §6.3.

GET  /epochs/stream    SSE for the publisher: first the current {kid, epoch}, then one event
                       per new epoch. The publisher then fetches the key with POST /key.
POST /key {kid}        Authorization is checked with the registry on EVERY request; the DEK is
                       returned wrapped to the caller (same wrap as GK). Refused -> 403 and
                       key_denied. Unknown/foreign kid -> 404. Registry unreachable -> 503.
POST /notify/revoked   From the registry only. With kas_rotate_on_revoke=true a new epoch starts
                       immediately (once per notification_id); with false nothing changes.
"""
from __future__ import annotations

import base64
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Awaitable, Callable

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import FastAPI, HTTPException, Request, Response
from sse_starlette.sse import EventSourceResponse

from common.config import RunConfig
from common.eventlog import EventLog
from common.wrap import wrap_key
from services.http import REGISTRY_URL, ServiceClient, client_cn
from services.kas.core import KeyStore
from services.rotation import run_schedule

Authorize = Callable[[str, int], Awaitable[dict]]
REGISTRY_CN = "registry"


async def epoch_events(store: KeyStore, cn: str, emit):
    last_sent = -1
    while True:
        epoch = store.current_epoch
        if epoch > last_sent:
            last_sent = epoch
            data = json.dumps({"kid": store.kid_for(epoch), "epoch": epoch})
            emit("ctrl_bytes", direction="out", bytes=len(data.encode()), peer=cn,
                 path="/epochs/stream", epoch=epoch)
            yield {"event": "epoch", "data": data}
        async with store.changed:
            await store.changed.wait_for(lambda: store.current_epoch > last_sent)


def create_app(store: KeyStore, cfg: RunConfig, log: EventLog, authorize: Authorize,
               cn_getter=client_cn, schedule=None) -> FastAPI:
    seen_notifications: set[str] = set()

    @asynccontextmanager
    async def lifespan(app):
        import asyncio

        log.start()
        log.emit("started", rotate_on_revoke=cfg.kas_rotate_on_revoke)
        task = asyncio.create_task(schedule(store)) if schedule else None
        yield
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        log.emit("stopped")
        log.close()

    app = FastAPI(lifespan=lifespan)

    @app.get("/epochs/stream")
    async def epochs_stream(request: Request):
        cn = cn_getter(request)
        if cn is None:
            raise HTTPException(status_code=403)
        try:
            decision = await authorize(cn, max(store.current_epoch, 0))
        except Exception:
            raise HTTPException(status_code=503)
        if not decision.get("authorized") or decision.get("role") != "publisher":
            raise HTTPException(status_code=403)
        return EventSourceResponse(epoch_events(store, cn, log.emit))

    @app.post("/key")
    async def key(request: Request):
        t0 = time.perf_counter_ns()
        cn = cn_getter(request)
        body = await request.body()
        log.emit("ctrl_bytes", direction="in", bytes=len(body), peer=cn, path="/key")

        def finish(decision: str, kid: str | None, status: int, payload: bytes = b"") -> Response:
            log.emit("kas_request", subject=cn, kid=kid, decision=decision,
                     duration_ns=time.perf_counter_ns() - t0)
            if payload:
                log.emit("ctrl_bytes", direction="out", bytes=len(payload), peer=cn, path="/key")
            return Response(payload, status_code=status, media_type="application/json")

        try:
            kid = json.loads(body)["kid"]
            if not isinstance(kid, str):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return finish("bad_request", None, 400)
        found = store.lookup(kid)
        if found is None:
            return finish("unknown_kid", kid, 404)
        epoch, dek = found
        if cn is None:
            log.emit("key_denied", subject=cn, kid=kid)
            return finish("denied", kid, 403)
        try:
            decision = await authorize(cn, epoch)  # every request: no authorization cache
        except Exception:
            return finish("authz_error", kid, 503)
        if not decision.get("authorized") or not decision.get("wrap_pub"):
            log.emit("key_denied", subject=cn, kid=kid)
            return finish("denied", kid, 403)

        pub = load_pem_public_key(decision["wrap_pub"].encode())
        t = time.perf_counter_ns()
        blob = wrap_key(dek, pub, cn, kid)
        log.emit("crypto_op", op="wrap", duration_ns=time.perf_counter_ns() - t, bytes=len(blob),
                 subject=cn, epoch=epoch)
        payload = json.dumps({"kid": kid, "epoch": epoch,
                              "wrapped": base64.b64encode(blob).decode()}).encode()
        return finish("granted", kid, 200, payload)

    @app.post("/notify/revoked", status_code=204)
    async def notify_revoked(request: Request):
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
        log.emit("revocation_notified", subject=subject, notification_id=nid, duplicate=duplicate,
                 rotate=cfg.kas_rotate_on_revoke)
        if cfg.kas_rotate_on_revoke and not duplicate:
            await store.rotate(store.current_epoch + 1, "revocation")
        return Response(status_code=204)

    return app


def build_app(cfg: RunConfig, identity_dir: Path, log: EventLog) -> FastAPI:
    registry = ServiceClient(REGISTRY_URL, identity_dir, log.emit)

    async def authorize(subject: str, epoch: int) -> dict:
        return await registry.get_json(f"/authorized?subject={subject}&epoch={epoch}")

    store = KeyStore(cfg.topic, log.emit)

    async def schedule(s: KeyStore) -> None:
        await run_schedule(s.rotate, lambda: s.current_epoch, cfg, log.emit)

    return create_app(store, cfg, log, authorize, schedule=schedule)
