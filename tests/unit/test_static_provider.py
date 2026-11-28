import asyncio
import os

import pytest

from keyproviders.base import KeyDenied, KeyUnavailable
from keyproviders.static import StaticKeyProvider

KID = "static:telemetry/s0:0:0"


def test_current_returns_kid_and_key():
    key = os.urandom(32)
    p = StaticKeyProvider({KID: key}, current_kid=KID)
    asyncio.run(p.start())
    assert p.current("telemetry/s0") == (KID, key)


def test_cached_and_get():
    key = os.urandom(32)
    p = StaticKeyProvider({KID: key}, preloaded=False)
    assert p.cached(KID) is None
    assert asyncio.run(p.get(KID, "telemetry/s0")) == key
    assert p.cached(KID) == key
    assert p.get_calls == [KID]


def test_preloaded_cached_without_get():
    key = os.urandom(32)
    p = StaticKeyProvider({KID: key})
    assert p.cached(KID) == key
    assert p.get_calls == []


def test_denied_and_unknown():
    p = StaticKeyProvider({KID: os.urandom(32)}, denied={KID}, preloaded=False)
    with pytest.raises(KeyDenied):
        asyncio.run(p.get(KID, "telemetry/s0"))
    with pytest.raises(KeyUnavailable):
        asyncio.run(p.get("x", "telemetry/s0"))
    assert p.cached(KID) is None


def test_delay_is_applied():
    p = StaticKeyProvider({KID: os.urandom(32)}, delay_s=0.05, preloaded=False)
    loop = asyncio.new_event_loop()
    t0 = loop.time()
    loop.run_until_complete(p.get(KID, "telemetry/s0"))
    assert loop.time() - t0 >= 0.05
    loop.close()
