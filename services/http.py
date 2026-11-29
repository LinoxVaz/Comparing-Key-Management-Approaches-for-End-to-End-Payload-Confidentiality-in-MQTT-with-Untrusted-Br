"""mTLS HTTP plumbing shared by the registry and the key services.

Server: FastAPI on uvicorn with TLS client-certificate verification. Neither uvicorn nor
hypercorn exposes the verified client certificate to the app, so ``PeerCertH11`` reads it in
``connection_made`` and adds the CN to every request scope as
``scope["extensions"]["tls"]["client_cn"]``. The CN is the caller's identity.

Client: ``ServiceClient`` wraps httpx with the same mTLS context as the MQTT clients and logs
``ctrl_bytes`` for every control-plane message (spec §10.1).
"""
from __future__ import annotations

import json
import os
import ssl
from pathlib import Path
from typing import AsyncIterator, Callable

import httpx
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from common.tls import client_ssl_context

HTTP_PORT = 8443
# Keep connections alive far longer than any rotation period, on servers and clients alike,
# so control-plane timings (acks, KAS requests, registry calls) measure the exchange, not a
# fresh mTLS handshake every time. Identical for every approach (fairness rule 1).
KEEPALIVE_S = 600
REGISTRY_URL = os.environ.get("REGISTRY_URL", f"https://registry:{HTTP_PORT}")
GK_URL = os.environ.get("GK_URL", f"https://gk-server:{HTTP_PORT}")
KAS_URL = os.environ.get("KAS_URL", f"https://kas:{HTTP_PORT}")
ABE_URL = os.environ.get("ABE_URL", f"https://abe-authority:{HTTP_PORT}")

Emit = Callable[..., None]


def _cn_from_peercert(cert: dict | None) -> str | None:
    for rdn in (cert or {}).get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


class PeerCertH11(H11Protocol):
    def connection_made(self, transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        cn = _cn_from_peercert(transport.get_extra_info("peercert"))
        inner = self.app

        async def app_with_cn(scope, receive, send):
            scope.setdefault("extensions", {})["tls"] = {"client_cn": cn}
            return await inner(scope, receive, send)

        self.app = app_with_cn


def client_cn(request) -> str | None:
    return request.scope.get("extensions", {}).get("tls", {}).get("client_cn")


def make_server(app, identity_dir: Path, host: str = "0.0.0.0", port: int = HTTP_PORT) -> uvicorn.Server:
    d = Path(identity_dir)
    config = uvicorn.Config(
        app, host=host, port=port, http=PeerCertH11, ws="none", log_level="warning",
        access_log=False, timeout_keep_alive=KEEPALIVE_S,
        ssl_keyfile=str(d / "tls.key"), ssl_certfile=str(d / "tls.crt"),
        ssl_ca_certs=str(d / "ca.crt"), ssl_cert_reqs=ssl.CERT_REQUIRED,
    )
    return uvicorn.Server(config)


def serve(app, identity_dir: Path, port: int = HTTP_PORT) -> None:
    make_server(app, identity_dir, port=port).run()


class ServiceClient:
    def __init__(self, base_url: str, identity_dir: Path, emit: Emit,
                 verify_hostname: bool = True, timeout_s: float = 10.0) -> None:
        ctx = client_ssl_context(identity_dir)
        ctx.check_hostname = verify_hostname
        self._peer = httpx.URL(base_url).host
        self._emit = emit
        self._client = httpx.AsyncClient(
            base_url=base_url, verify=ctx, timeout=httpx.Timeout(timeout_s, read=None),
            limits=httpx.Limits(keepalive_expiry=KEEPALIVE_S))

    def _ctrl(self, direction: str, n: int, path: str) -> None:
        self._emit("ctrl_bytes", direction=direction, bytes=n, peer=self._peer, path=path)

    async def get_json(self, path: str):
        r = await self._client.get(path)
        self._ctrl("in", len(r.content), path)
        r.raise_for_status()
        return r.json()

    async def post_json(self, path: str, body: dict):
        data = json.dumps(body).encode()
        self._ctrl("out", len(data), path)
        r = await self._client.post(path, content=data, headers={"content-type": "application/json"})
        self._ctrl("in", len(r.content), path)
        r.raise_for_status()
        return r.json() if r.content else None

    async def stream_sse(self, path: str) -> AsyncIterator[tuple[str, str]]:
        async with self._client.stream("GET", path, headers={"accept": "text/event-stream"}) as r:
            r.raise_for_status()
            event, data = "message", []
            async for line in r.aiter_lines():
                if line == "":
                    if data:
                        payload = "\n".join(data)
                        # ctrl_bytes convention: application payload (the SSE data field)
                        self._ctrl("in", len(payload.encode()), path)
                        yield event, payload
                    event, data = "message", []
                elif line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].lstrip())

    async def aclose(self) -> None:
        await self._client.aclose()
