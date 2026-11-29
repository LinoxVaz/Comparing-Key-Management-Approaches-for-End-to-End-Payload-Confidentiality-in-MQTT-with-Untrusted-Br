import pytest
from fastapi.testclient import TestClient

from common.config import RunConfig
from common.eventlog import EventLog
from pki.init_pki import generate
from services.registry.app import AuthzTable, Entry, create_app


@pytest.fixture(scope="module")
def public(tmp_path_factory):
    root = tmp_path_factory.mktemp("reg")
    generate(root, 3)
    return root / "public"


def _cfg(experiment="E0"):
    return RunConfig(run_id="r1", approach="gk", experiment=experiment, n_subscribers=3)


def test_table_e0_members(public):
    t = AuthzTable.from_config(_cfg(), public)
    assert sorted(e.subject for e in t.members(0)) == [
        "publisher", "sub-authorized-0", "sub-authorized-1", "sub-authorized-2"]
    assert {e.role for e in t.members(0)} == {"publisher", "subscriber"}
    assert all("PUBLIC KEY" in e.wrap_pub_pem for e in t.members(0))


def test_table_e1_includes_revoked(public):
    assert "sub-revoked" in {e.subject for e in AuthzTable.from_config(_cfg("E1"), public).members(0)}


def test_never_authorized(public):
    t = AuthzTable.from_config(_cfg("E1"), public)
    for s in ("rogue", "sub-unauthorized", "archive", "late-joiner", "gk-server", "mosquitto"):
        assert not t.is_authorized(s, 0)
        assert s not in {e.subject for e in t.members(0)}


def test_validity_range():
    t = AuthzTable([Entry("x", "subscriber", "pem", 0, 2)])
    assert t.is_authorized("x", 2) and not t.is_authorized("x", 3)
    assert [e.subject for e in t.members(3)] == []


def test_members_endpoint_restricted(public, tmp_path):
    log = EventLog(tmp_path / "registry.jsonl", "r1", "registry", "registry")
    app = create_app(AuthzTable.from_config(_cfg(), public), log,
                     cn_getter=lambda request: request.headers.get("x-test-cn"))
    with TestClient(app) as client:
        ok = client.get("/members", params={"epoch": 0}, headers={"x-test-cn": "gk-server"})
        assert ok.status_code == 200
        assert {m["subject"] for m in ok.json()} >= {"publisher", "sub-authorized-0"}
        assert all("PUBLIC KEY" in m["wrap_pub"] for m in ok.json())
        assert client.get("/members", params={"epoch": 0}, headers={"x-test-cn": "publisher"}).status_code == 403
        auth = client.get("/authorized", params={"subject": "rogue", "epoch": 0}, headers={"x-test-cn": "kas"})
        assert auth.json() == {"authorized": False, "role": None, "wrap_pub": None}


def test_authorized_returns_role_and_wrap_pub(public, tmp_path):
    log = EventLog(tmp_path / "registry.jsonl", "r1", "registry", "registry")
    app = create_app(AuthzTable.from_config(_cfg(), public), log,
                     cn_getter=lambda request: request.headers.get("x-test-cn"))
    with TestClient(app) as client:
        r = client.get("/authorized", params={"subject": "sub-authorized-0", "epoch": 0},
                       headers={"x-test-cn": "kas"}).json()
        assert r["authorized"] is True and r["role"] == "subscriber" and "PUBLIC KEY" in r["wrap_pub"]
        p = client.get("/authorized", params={"subject": "publisher", "epoch": 0},
                       headers={"x-test-cn": "kas"}).json()
        assert p["role"] == "publisher"
