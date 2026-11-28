"""M0 spike: charm-crypto AC17 (FAME-style CP-ABE) works inside the services image.

These tests pin the library behaviour that the CP-ABE key provider (P4) relies on.
"""
import hashlib
from types import SimpleNamespace

import pytest
from charm.core.engine.util import bytesToObject, objectToBytes
from charm.schemes.abenc.ac17 import AC17CPABE
from charm.toolbox.pairinggroup import GT, PairingGroup

PAIRING_GROUP = "BN254"
ATTRS_V0 = ["TELEMETRY", "MV0"]
POLICY_V0 = "(TELEMETRY and MV0)"
POLICY_V1 = "(TELEMETRY and MV1)"


@pytest.fixture(scope="module")
def abe():
    group = PairingGroup(PAIRING_GROUP)
    cpabe = AC17CPABE(group, 2)
    pk, msk = cpabe.setup()
    return SimpleNamespace(group=group, cpabe=cpabe, pk=pk, msk=msk)


def _try_decrypt(abe, ct, key):
    """Return the decrypted GT element, or None if charm raises."""
    try:
        return abe.cpabe.decrypt(abe.pk, ct, key)
    except Exception:
        return None


def _derive_dek(group, gt_element) -> bytes:
    return hashlib.sha256(group.serialize(gt_element)).digest()


def test_ac17_roundtrip(abe):
    key = abe.cpabe.keygen(abe.pk, abe.msk, ATTRS_V0)
    msg = abe.group.random(GT)
    ct = abe.cpabe.encrypt(abe.pk, msg, POLICY_V0)
    assert abe.cpabe.decrypt(abe.pk, ct, key) == msg


def test_ac17_unsatisfied_policy_returns_none_and_prints(abe, capsys):
    """charm signals an unsatisfied policy by printing and returning None (no exception).
    P4 maps None to a fail-closed rejection and keeps the print off the hot path."""
    key = abe.cpabe.keygen(abe.pk, abe.msk, ATTRS_V0)
    msg = abe.group.random(GT)
    ct = abe.cpabe.encrypt(abe.pk, msg, POLICY_V1)
    assert abe.cpabe.decrypt(abe.pk, ct, key) is None
    assert "Policy not satisfied" in capsys.readouterr().out


def test_ac17_tampered_wire_policy_yields_wrong_element_silently(abe):
    """If the policy string carried next to the ciphertext is relaxed, decrypt returns a
    wrong GT element with no error. P4 must rebuild the policy from the kid's
    member_version and never trust a policy string from the wire."""
    key = abe.cpabe.keygen(abe.pk, abe.msk, ATTRS_V0)
    msg = abe.group.random(GT)
    ct = abe.cpabe.encrypt(abe.pk, msg, POLICY_V1)
    ct_bytes = _ct_to_bytes(abe, ct, "(TELEMETRY or MV1)")
    result = _try_decrypt(abe, _ct_from_bytes(abe, ct_bytes), key)
    assert result is not None and result != msg


def _ct_to_bytes(abe, ct, policy_str: str) -> bytes:
    """objectToBytes cannot serialize the parsed policy tree (BinNode), so the
    policy travels as its source string and is re-parsed on the other side."""
    body = {k: v for k, v in ct.items() if k != "policy"}
    body["policy_str"] = policy_str
    return objectToBytes(body, abe.group)


def _ct_from_bytes(abe, data: bytes) -> dict:
    body = bytesToObject(data, abe.group)
    body["policy"] = abe.cpabe.util.createPolicy(body.pop("policy_str"))
    return body


def test_ac17_serialization_roundtrip(abe):
    key = abe.cpabe.keygen(abe.pk, abe.msk, ATTRS_V0)
    msg = abe.group.random(GT)
    ct = abe.cpabe.encrypt(abe.pk, msg, POLICY_V0)

    ct_bytes = _ct_to_bytes(abe, ct, POLICY_V0)
    key_bytes = objectToBytes(key, abe.group)
    assert isinstance(ct_bytes, bytes) and isinstance(key_bytes, bytes)

    ct2 = _ct_from_bytes(abe, ct_bytes)
    key2 = bytesToObject(key_bytes, abe.group)
    assert abe.cpabe.decrypt(abe.pk, ct2, key2) == msg


def test_dek_derivation_is_32_bytes_and_deterministic(abe):
    key = abe.cpabe.keygen(abe.pk, abe.msk, ATTRS_V0)
    msg = abe.group.random(GT)
    dek_publisher = _derive_dek(abe.group, msg)

    ct = abe.cpabe.encrypt(abe.pk, msg, POLICY_V0)
    recovered = abe.cpabe.decrypt(abe.pk, ct, key)
    dek_subscriber = _derive_dek(abe.group, recovered)

    assert len(dek_publisher) == 32
    assert dek_publisher == dek_subscriber
