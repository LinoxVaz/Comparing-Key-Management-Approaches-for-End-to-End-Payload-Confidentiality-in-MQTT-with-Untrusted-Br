import asyncio
from pathlib import Path

import pytest

from common.config import RunConfig
from common.pipeline import (
    Accepted,
    PlaintextReceiver,
    PlaintextSender,
    Rejected,
    RoleContext,
    make_receiver,
    make_sender,
)
from common.telemetry import build_payload, msg_id_for

TOPIC = "telemetry/s0"
CTX = RoleContext("sub-authorized", "sub-authorized-0", Path("/nonexistent"), lambda e, **f: None)


def _cfg(approach="tls_only"):
    return RunConfig(run_id="r1", approach=approach, experiment="E0")


def _receive(data):
    results = []
    asyncio.run(PlaintextReceiver(results.append).receive(TOPIC, data))
    return results


def test_plaintext_roundtrip():
    payload = build_payload("r1", 1, 7, 256)
    assert PlaintextSender().protect(TOPIC, 7, payload) == payload
    assert _receive(payload) == [Accepted(msg_id_for(1, 7), 7, "publisher")]


@pytest.mark.parametrize("data", [b"\xff\xfe", b"{}", b"", b"[1,2]"])
def test_plaintext_rejects_garbage(data):
    assert _receive(data) == [Rejected("malformed")]


def test_unknown_reason_rejected():
    with pytest.raises(ValueError):
        Rejected("nope")


def test_factories_tls_only():
    assert isinstance(make_sender(_cfg(), CTX), PlaintextSender)
    assert isinstance(make_receiver(_cfg(), CTX, lambda r: None), PlaintextReceiver)


def test_factories_gk(tmp_path, monkeypatch):
    import shutil

    from common.pipeline import ProtectedReceiver, ProtectedSender
    from keyproviders.gk import GkPublisherProvider, GkSubscriberProvider
    from pki.init_pki import generate

    generate(tmp_path / "pki", 1)
    pubs = tmp_path / "publishers"
    shutil.copytree(tmp_path / "pki" / "public" / "publisher", pubs / "publisher")
    monkeypatch.setenv("PUBLISHERS_DIR", str(pubs))
    cfg = _cfg("gk").replace(t0_ns=0)
    pub_ctx = RoleContext("publisher", "publisher", tmp_path / "pki" / "publisher" / "publisher",
                          lambda e, **f: None)
    sub_ctx = RoleContext("sub-authorized", "sub-authorized-0",
                          tmp_path / "pki" / "sub-authorized" / "sub-authorized-0", lambda e, **f: None)
    sender = make_sender(cfg, pub_ctx)
    receiver = make_receiver(cfg, sub_ctx, lambda r: None)
    assert isinstance(sender, ProtectedSender) and isinstance(sender.provider, GkPublisherProvider)
    assert isinstance(receiver, ProtectedReceiver) and isinstance(receiver.provider, GkSubscriberProvider)
    assert receiver._trust.ids() == ["publisher"]


def test_factories_kas(tmp_path, monkeypatch):
    import shutil

    from common.pipeline import ProtectedReceiver, ProtectedSender
    from keyproviders.kas import KasPublisherProvider, KasSubscriberProvider
    from pki.init_pki import generate

    generate(tmp_path / "pki", 1)
    shutil.copytree(tmp_path / "pki" / "public" / "publisher", tmp_path / "pubs" / "publisher")
    monkeypatch.setenv("PUBLISHERS_DIR", str(tmp_path / "pubs"))
    cfg = _cfg("kas").replace(t0_ns=0, kas_cache_ttl_s=3.5)
    sender = make_sender(cfg, RoleContext("publisher", "publisher",
                                          tmp_path / "pki" / "publisher" / "publisher", lambda e, **f: None))
    receiver = make_receiver(cfg, RoleContext("sub-authorized", "sub-authorized-0",
                                              tmp_path / "pki" / "sub-authorized" / "sub-authorized-0",
                                              lambda e, **f: None), lambda r: None)
    assert isinstance(sender, ProtectedSender) and isinstance(sender.provider, KasPublisherProvider)
    assert isinstance(receiver, ProtectedReceiver) and isinstance(receiver.provider, KasSubscriberProvider)
    assert receiver.provider._ttl == 3.5


def test_factories_abe(tmp_path, monkeypatch):
    import shutil

    from clients.keychannel import KeyChannel
    from common.pipeline import ProtectedReceiver, ProtectedSender
    from keyproviders.abe import AbePublisherProvider, AbeSubscriberProvider
    from pki.init_pki import generate

    generate(tmp_path / "pki", 1)
    shutil.copytree(tmp_path / "pki" / "public" / "publisher", tmp_path / "pubs" / "publisher")
    monkeypatch.setenv("PUBLISHERS_DIR", str(tmp_path / "pubs"))
    cfg = _cfg("abe").replace(t0_ns=0)
    emit = lambda e, **f: None
    sender = make_sender(cfg, RoleContext("publisher", "publisher",
                                          tmp_path / "pki" / "publisher" / "publisher", emit,
                                          KeyChannel(emit)))
    receiver = make_receiver(cfg, RoleContext("sub-authorized", "sub-authorized-0",
                                              tmp_path / "pki" / "sub-authorized" / "sub-authorized-0",
                                              emit, KeyChannel(emit)), lambda r: None)
    assert isinstance(sender, ProtectedSender) and isinstance(sender.provider, AbePublisherProvider)
    assert isinstance(receiver, ProtectedReceiver) and isinstance(receiver.provider, AbeSubscriberProvider)
