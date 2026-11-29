import time

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common import abe
from common.trust import PublisherTrust
from pki.init_pki import generate

KID0 = "abe:telemetry/s0:0:0"


@pytest.fixture(scope="module")
def setup():
    s = abe.scheme()
    pk, msk = s.setup()
    return s, pk, msk


@pytest.fixture(scope="module")
def ids(tmp_path_factory):
    root = tmp_path_factory.mktemp("abe")
    generate(root, 1)
    key = lambda c: load_pem_private_key((root / c / c / "sign.key").read_bytes(), None)
    trust = PublisherTrust.from_dir(root / "public", root / "ca-private" / "ca.crt")
    return key("publisher"), key("rogue"), PublisherTrust({"publisher": trust.get("publisher")})


def test_group_is_mnt224():
    assert abe.GROUP_NAME == "MNT224"


def test_encap_decap_roundtrip(setup):
    s, pk, msk = setup
    uk = s.keygen(pk, msk, abe.attributes_for(0))
    dek, ct = abe.encapsulate(pk, 0)
    assert len(dek) == 32
    data = abe.ct_to_bytes(ct)
    assert abe.decapsulate(pk, abe.loads(abe.dumps(uk)), abe.ct_from_bytes(data, 0), 0) == dek


def test_unsatisfied_policy_is_denied_without_print(setup, capsys):
    s, pk, msk = setup
    uk = s.keygen(pk, msk, abe.attributes_for(0))
    _, ct = abe.encapsulate(pk, 1)
    with pytest.raises(abe.AbeDenied):
        abe.decapsulate(pk, uk, abe.ct_from_bytes(abe.ct_to_bytes(ct), 1), 1)
    assert capsys.readouterr().out == ""


def test_policy_rebuilt_from_mv_not_wire(setup):
    s, pk, msk = setup
    _, ct = abe.encapsulate(pk, 0)
    data = abe.ct_to_bytes(ct)
    assert b"policy" not in data
    uk0 = s.keygen(pk, msk, abe.attributes_for(0))
    with pytest.raises(abe.AbeDenied):  # rebuilt for MV1: an MV0 key never satisfies it
        abe.decapsulate(pk, uk0, abe.ct_from_bytes(data, 1), 1)


def test_key_message_roundtrip(ids):
    pub, _, trust = ids
    msg = abe.sign_key_message(KID0, b"ct-bytes", pub, "publisher", 0)
    assert abe.open_key_message(msg, trust, KID0) == b"ct-bytes"


def test_forged_key_message_rejected(ids):
    pub, rogue, trust = ids
    good = abe.sign_key_message(KID0, b"ct", pub, "publisher", 0)
    bad = [
        abe.sign_key_message(KID0, b"ct", rogue, "publisher", 0),   # wrong signer
        abe.sign_key_message(KID0, b"ct", rogue, "rogue", 0),       # unknown publisher
        good[:-1] + bytes([good[-1] ^ 1]),                          # flipped signature byte
        b"garbage",
    ]
    for data in bad:
        with pytest.raises(ValueError):
            abe.open_key_message(data, trust, KID0)
    with pytest.raises(ValueError):  # kid mismatch
        abe.open_key_message(good, trust, "abe:telemetry/s0:1:0")


def test_uncompressed_serialization_parses_fast(setup):
    """Compressed G2 points cost ~13 ms each to decompress on MNT224; uncompressed ~0."""
    s, pk, msk = setup
    _, ct = abe.encapsulate(pk, 0)
    data = abe.ct_to_bytes(ct)
    t = time.perf_counter()
    for _ in range(5):
        abe.ct_from_bytes(data, 0)
    assert (time.perf_counter() - t) / 5 < 0.005
    uk = s.keygen(pk, msk, abe.attributes_for(0))
    assert abe.loads(abe.dumps(uk))["attr_list"] == uk["attr_list"]
    assert abe.dumps(pk) and abe.loads(abe.dumps(pk)).keys() == pk.keys()


def test_key_message_is_typed(ids):
    from common.envelope import open_signed
    pub, _, trust = ids
    signed = open_signed(abe.sign_key_message(KID0, b"ct", pub, "publisher", 0))
    assert signed.msg_type == "key"
