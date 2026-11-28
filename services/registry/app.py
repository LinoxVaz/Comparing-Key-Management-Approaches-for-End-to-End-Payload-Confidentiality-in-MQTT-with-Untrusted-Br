"""Registry: CA trust anchor + authorization server (spec §5.2).

Holds the authorization table. Each entry has a validity range in key epochs
(``authorized_from_epoch`` / ``authorized_until_epoch``, the E2 hook of spec §11). Only key
services may read it. Scheduled authorization changes and revocation notifications are added
in P5.
"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response

from common.config import RunConfig
from common.eventlog import EventLog
from services.http import client_cn

KEY_SERVICES = frozenset({"gk-server", "kas", "abe-authority"})
POOL_PREFIX = "sub-authorized-"


@dataclass
class Entry:
    subject: str
    role: str
    wrap_pub_pem: str
    authorized_from_epoch: int = 0
    authorized_until_epoch: int | None = None

    def valid_at(self, epoch: int) -> bool:
        return self.authorized_from_epoch <= epoch and (
            self.authorized_until_epoch is None or epoch <= self.authorized_until_epoch)


class AuthzTable:
    def __init__(self, entries: list[Entry]) -> None:
        self._entries = {e.subject: e for e in entries}

    @classmethod
    def from_config(cls, cfg: RunConfig, public_dir: Path) -> "AuthzTable":
        public_dir = Path(public_dir)
        subjects = [("publisher", "publisher")]
        subjects += [(d.name, "subscriber") for d in sorted(public_dir.iterdir())
                     if d.is_dir() and d.name.startswith(POOL_PREFIX)]
        if cfg.experiment == "E1":
            subjects.append(("sub-revoked", "subscriber"))
        entries = [Entry(s, role, (public_dir / s / "wrap.pub").read_text(encoding="utf-8"))
                   for s, role in subjects]
        return cls(entries)

    def members(self, epoch: int) -> list[Entry]:
        return [e for e in self._entries.values() if e.valid_at(epoch)]

    def is_authorized(self, subject: str, epoch: int) -> bool:
        e = self._entries.get(subject)
        return e is not None and e.valid_at(epoch)

    def entry(self, subject: str) -> Entry | None:
        return self._entries.get(subject)


def create_app(table: AuthzTable, log: EventLog, cn_getter=client_cn) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        log.start()
        log.emit("started")
        yield
        log.emit("stopped")
        log.close()

    app = FastAPI(lifespan=lifespan)

    def _require_key_service(request: Request) -> str:
        cn = cn_getter(request)
        if cn not in KEY_SERVICES:
            raise HTTPException(status_code=403)
        return cn

    def _reply(body, cn: str, path: str) -> Response:
        data = json.dumps(body).encode()
        log.emit("ctrl_bytes", direction="out", bytes=len(data), peer=cn, path=path)
        return Response(data, media_type="application/json")

    @app.get("/members")
    async def members(request: Request, epoch: int):
        cn = _require_key_service(request)
        body = [{"subject": e.subject, "role": e.role, "wrap_pub": e.wrap_pub_pem}
                for e in table.members(epoch)]
        return _reply(body, cn, "/members")

    @app.get("/authorized")
    async def authorized(request: Request, subject: str, epoch: int):
        cn = _require_key_service(request)
        ok = table.is_authorized(subject, epoch)
        e = table.entry(subject) if ok else None
        body = {"authorized": ok, "role": e.role if e else None,
                "wrap_pub": e.wrap_pub_pem if e else None}
        return _reply(body, cn, "/authorized")

    return app
