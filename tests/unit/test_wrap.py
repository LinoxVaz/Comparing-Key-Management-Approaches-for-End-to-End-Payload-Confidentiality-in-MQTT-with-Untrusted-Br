import os

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from common.wrap import WRAP_OVERHEAD, unwrap_key, wrap_key

KID = "gk:telemetry/s0:3:0"


@pytest.fixture
def member():
    return X25519PrivateKey.generate()


def test_wrap_roundtrip(member):
    dek = os.urandom(32)
    blob = wrap_key(dek, member.public_key(), "sub-authorized-0", KID)
    assert len(blob) == 32 + WRAP_OVERHEAD
    assert unwrap_key(blob, member, "sub-authorized-0", KID) == dek


def test_wrap_is_randomized(member):
    dek = os.urandom(32)
    assert wrap_key(dek, member.public_key(), "m", KID) != wrap_key(dek, member.public_key(), "m", KID)


def test_wrap_bound_to_recipient_and_kid(member):
    blob = wrap_key(os.urandom(32), member.public_key(), "sub-authorized-0", KID)
    with pytest.raises(ValueError):
        unwrap_key(blob, X25519PrivateKey.generate(), "sub-authorized-0", KID)
    with pytest.raises(ValueError):
        unwrap_key(blob, member, "sub-authorized-1", KID)
    with pytest.raises(ValueError):
        unwrap_key(blob, member, "sub-authorized-0", "gk:telemetry/s0:4:0")


@pytest.mark.parametrize("index", [0, 31, 32, 44, 60, -1])
def test_tampered_blob_rejected(member, index):
    blob = bytearray(wrap_key(os.urandom(32), member.public_key(), "m", KID))
    blob[index] ^= 1
    with pytest.raises(ValueError):
        unwrap_key(bytes(blob), member, "m", KID)


def test_truncated_blob_rejected(member):
    blob = wrap_key(os.urandom(32), member.public_key(), "m", KID)
    with pytest.raises(ValueError):
        unwrap_key(blob[:40], member, "m", KID)
