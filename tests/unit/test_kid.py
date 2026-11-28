import pytest

from common.kid import Kid, make_kid, parse_kid


def test_kid_roundtrip():
    s = make_kid("gk", "telemetry/s0", 3, 1)
    assert s == "gk:telemetry/s0:3:1"
    assert parse_kid(s) == Kid("gk", "telemetry/s0", 3, 1)


def test_kid_with_nested_topic():
    assert parse_kid("kas:telemetry/site1/s0:0:0").topic == "telemetry/site1/s0"


@pytest.mark.parametrize("bad", ["gk:telemetry/s0:3", "foo:telemetry/s0:0:0", "gk:telemetry/s0:-1:0",
                                 "gk:telemetry/s0:x:0", "", "gk:telemetry/s0:0:0:0"])
def test_parse_kid_rejects(bad):
    with pytest.raises(ValueError):
        parse_kid(bad)


def test_make_kid_rejects_negative_epoch():
    with pytest.raises(ValueError):
        make_kid("gk", "telemetry/s0", -1, 0)
