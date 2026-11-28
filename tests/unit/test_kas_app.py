import asyncio
import base64
import json

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi.testclient import TestClient

from common.config import RunConfig
from common.eventlog import EventLog
from common.wrap import unwrap_key
from pki.init_pki import generate
from services.kas.app import create_app, epoch_events
from services.kas.core import KeyStore

TOPIC = "telemetry/s0"


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root = tmp_path_factory.mktemp("kas")
    generate(root, 1)
    return root


class FakeAuthz:
    def __init__(self, pki, fail=False):
        self.calls = []
        self.fail = fail
        self.table = {
            "publisher": ("publisher", (pki / "public" / "publisher" / "wrap.pub").read_text()),
            "sub-authorized-0": ("subscriber",
                                 (pki / "public" / "sub-authorized-0" / "wrap.pub").read_text()),
        }

    async def __call__(self, subject, epoch):
        self.calls.append((subject, epoch))
        if self.fail:
            raise ConnectionError("registry down")
        if subject in self.table:
            role, pem = self.table[subject]
            return {"authorized": True, "role": role, "wrap_pub": pem}
        return {"authorized": False, "role": None, "wrap_pub": None}


def _cfg(rotate_on_revoke=False):
    return RunConfig(run_id="r1", approach="kas", experiment="E0",
                     kas_rotate_on_revoke=rotate_on_revoke)


def _setup(pki, tmp_path, authz=None, rotate_on_revoke=False):
    tmp_path.mkdir(parents=True, exist_ok=True)
    store = KeyStore(TOPIC, lambda e, **f: None)
    asyncio.run(store.rotate(0, "initial"))
    log = EventLog(tmp_path / "kas.jsonl", "r1", "kas", "kas")
    authz = authz or FakeAuthz(pki)
    app = create_app(store, _cfg(rotate_on_revoke), log, authz,
                     cn_getter=lambda r: r.headers.get("x-test-cn"))
    return store, app, authz, log


def _events(log):
    log.flush()
    return [json.loads(l) for l in log.path.read_text().splitlines()] if log.path.exists() else []


def _post(c, cn, kid):
    return c.post("/key", json={"kid": kid}, headers={"x-test-cn": cn})


def test_authorized_request_gets_wrapped_key(pki, tmp_path):
    store, app, _, log = _setup(pki, tmp_path)
    kid = store.kid_for(0)
    with TestClient(app) as c:
        r = _post(c, "sub-authorized-0", kid)
    assert r.status_code == 200
    body = r.json()
    priv = load_pem_private_key((pki / "sub-authorized" / "sub-authorized-0" / "wrap.key").read_bytes(), None)
    assert unwrap_key(base64.b64decode(body["wrapped"]), priv, "sub-authorized-0", kid) == store.epochs[0]["dek"]
    ev = _events(log)
    (req,) = [e for e in ev if e["event"] == "kas_request"]
    assert req["decision"] == "granted" and req["subject"] == "sub-authorized-0" and req["duration_ns"] > 0
    assert [e for e in ev if e["event"] == "crypto_op" and e["op"] == "wrap"]


def test_unauthorized_request_is_403_and_logged(pki, tmp_path):
    store, app, _, log = _setup(pki, tmp_path)
    with TestClient(app) as c:
        assert _post(c, "rogue", store.kid_for(0)).status_code == 403
    ev = _events(log)
    assert [e["subject"] for e in ev if e["event"] == "key_denied"] == ["rogue"]
    assert [e["decision"] for e in ev if e["event"] == "kas_request"] == ["denied"]


def test_authorization_checked_on_every_request(pki, tmp_path):
    store, app, authz, _ = _setup(pki, tmp_path)
    with TestClient(app) as c:
        for _ in range(3):
            assert _post(c, "sub-authorized-0", store.kid_for(0)).status_code == 200
    assert authz.calls == [("sub-authorized-0", 0)] * 3


def test_unknown_or_foreign_kid(pki, tmp_path):
    _, app, authz, log = _setup(pki, tmp_path)
    with TestClient(app) as c:
        for kid in ("kas:telemetry/s0:9:0", "kas:telemetry/other:0:0", "x"):
            assert _post(c, "sub-authorized-0", kid).status_code == 404
        assert c.post("/key", content=b"nope", headers={"x-test-cn": "sub-authorized-0"}).status_code == 400
    ev = _events(log)
    assert not [e for e in ev if e["event"] == "key_denied"]
    assert authz.calls == []
    assert {e["decision"] for e in ev if e["event"] == "kas_request"} == {"unknown_kid", "bad_request"}


def test_registry_down_fails_closed(pki, tmp_path):
    store, app, _, log = _setup(pki, tmp_path, authz=FakeAuthz(pki, fail=True))
    with TestClient(app) as c:
        assert _post(c, "sub-authorized-0", store.kid_for(0)).status_code == 503
    assert [e["decision"] for e in _events(log) if e["event"] == "kas_request"] == ["authz_error"]


def test_epoch_stream_publisher_only(pki, tmp_path):
    store, app, authz, _ = _setup(pki, tmp_path)
    with TestClient(app) as c:
        assert c.get("/epochs/stream", headers={"x-test-cn": "sub-authorized-0"}).status_code == 403
        assert c.get("/epochs/stream", headers={"x-test-cn": "rogue"}).status_code == 403

    async def go():
        gen = epoch_events(store, "publisher", lambda e, **f: None)
        first = await gen.__anext__()
        nxt = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0.01)
        await store.rotate(1, "periodic")
        second = await asyncio.wait_for(nxt, 1)
        await gen.aclose()
        return json.loads(first["data"]), json.loads(second["data"])

    first, second = asyncio.run(go())
    assert first == {"kid": "kas:telemetry/s0:0:0", "epoch": 0}
    assert second == {"kid": "kas:telemetry/s0:1:0", "epoch": 1}


def test_rotate_on_revoke_modes_and_idempotency(pki, tmp_path):
    def notify(c, cn, nid):
        return c.post("/notify/revoked", json={"subject": "sub-revoked", "notification_id": nid},
                      headers={"x-test-cn": cn})

    store, app, _, _ = _setup(pki, tmp_path, rotate_on_revoke=True)
    with TestClient(app) as c:
        assert notify(c, "registry", "n1").status_code == 204
        assert notify(c, "registry", "n1").status_code == 204
        assert notify(c, "rogue", "n2").status_code == 403
    assert sorted(store.epochs) == [0, 1]
    assert store.epochs[1]["reason"] == "revocation"

    store, app, _, _ = _setup(pki, tmp_path / "off", rotate_on_revoke=False)
    with TestClient(app) as c:
        assert notify(c, "registry", "n1").status_code == 204
    assert sorted(store.epochs) == [0]
