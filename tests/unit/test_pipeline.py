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


@pytest.mark.parametrize("approach", ["gk", "abe", "kas"])
def test_factories_unimplemented_approach(approach):
    with pytest.raises(NotImplementedError):
        make_sender(_cfg(approach), CTX)
    with pytest.raises(NotImplementedError):
        make_receiver(_cfg(approach), CTX, lambda r: None)
