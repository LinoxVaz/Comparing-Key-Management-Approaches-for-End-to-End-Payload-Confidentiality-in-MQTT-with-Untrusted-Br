import asyncio
import socket
import ssl
import threading
import time

import httpx
import pytest
from fastapi import FastAPI, Request
from sse_starlette.sse import EventSourceResponse

from pki.init_pki import generate
from services.http import ServiceClient, client_cn, make_server


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    pki = tmp_path_factory.mktemp("svc")
    generate(pki, 1)
    app = FastAPI()

    @app.get("/who")
    async def who(request: Request):
        return {"cn": client_cn(request)}

    @app.get("/events")
    async def events():
        async def gen():
            for i in range(3):
                yield {"event": "tick", "data": f'{{"i": {i}}}'}
        return EventSourceResponse(gen())

    port = _free_port()
    srv = make_server(app, pki / "registry" / "registry", host="127.0.0.1", port=port)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    deadline = time.time() + 10
    while not srv.started and time.time() < deadline:
        time.sleep(0.05)
    yield pki, f"https://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(timeout=5)


def _client(pki, name, base, events):
    return ServiceClient(base, pki / name / name, lambda e, **f: events.append((e, f)),
                         verify_hostname=False)


def test_client_cn_reaches_handler(server):
    pki, base = server

    async def go(name):
        c = _client(pki, name, base, [])
        try:
            return await c.get_json("/who")
        finally:
            await c.aclose()

    assert asyncio.run(go("publisher")) == {"cn": "publisher"}
    assert asyncio.run(go("rogue")) == {"cn": "rogue"}


def test_client_without_cert_refused(server):
    pki, base = server
    ctx = ssl.create_default_context(cafile=str(pki / "publisher" / "publisher" / "ca.crt"))
    ctx.check_hostname = False
    with pytest.raises(Exception):
        httpx.get(base + "/who", verify=ctx)


def test_service_client_sse_and_ctrl_bytes(server):
    pki, base = server
    events = []

    async def go():
        c = _client(pki, "publisher", base, events)
        try:
            return [(e, d) async for e, d in c.stream_sse("/events")]
        finally:
            await c.aclose()

    got = asyncio.run(go())
    assert got == [("tick", '{"i": 0}'), ("tick", '{"i": 1}'), ("tick", '{"i": 2}')]
    inbound = [f for e, f in events if e == "ctrl_bytes" and f["direction"] == "in"]
    assert len(inbound) == 3 and all(f["bytes"] > 0 and f["path"] == "/events" for f in inbound)


def test_keepalive_outlasts_rotation_and_websockets_disabled(tmp_path):
    from services.http import KEEPALIVE_S, make_server
    generate(tmp_path, 1)
    cfg = make_server(FastAPI(), tmp_path / "registry" / "registry").config
    assert cfg.timeout_keep_alive >= KEEPALIVE_S >= 300
    assert cfg.ws == "none"
    c = ServiceClient("https://registry:8443", tmp_path / "publisher" / "publisher", lambda e, **f: None)
    assert c._client._transport._pool._keepalive_expiry >= KEEPALIVE_S


def test_sse_ctrl_bytes_count_data_only(server):
    pki, base = server
    events = []

    async def go():
        c = _client(pki, "publisher", base, events)
        try:
            return [d async for _, d in c.stream_sse("/events")]
        finally:
            await c.aclose()

    datas = asyncio.run(go())
    inbound = [f["bytes"] for e, f in events if e == "ctrl_bytes" and f["direction"] == "in"]
    assert inbound == [len(d.encode()) for d in datas]
