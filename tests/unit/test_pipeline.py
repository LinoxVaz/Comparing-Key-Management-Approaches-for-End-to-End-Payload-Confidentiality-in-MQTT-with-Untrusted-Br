import pytest

from common.config import RunConfig
from common.pipeline import Accepted, PlaintextPipeline, Rejected, make_pipeline
from common.telemetry import build_payload, msg_id_for

TOPIC = "telemetry/s0"


def _cfg(approach="tls_only"):
    return RunConfig(run_id="r1", approach=approach, experiment="E0")


def test_plaintext_pipeline_roundtrip():
    p = PlaintextPipeline()
    payload = build_payload("r1", 1, 7, 256)
    assert p.protect(TOPIC, 7, payload) == payload
    assert p.unprotect(TOPIC, payload) == Accepted(msg_id=msg_id_for(1, 7), seq=7,
                                                   publisher_id="publisher")


@pytest.mark.parametrize("data", [b"\xff\xfe", b"{}", b"", b"[1,2]"])
def test_plaintext_pipeline_rejects_garbage(data):
    assert PlaintextPipeline().unprotect(TOPIC, data) == Rejected("malformed")


def test_make_pipeline_tls_only():
    assert isinstance(make_pipeline(_cfg(), "publisher"), PlaintextPipeline)


def test_make_pipeline_unimplemented_approach():
    with pytest.raises(NotImplementedError):
        make_pipeline(_cfg("gk"), "subscriber")
