import shutil

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common.trust import PublisherTrust
from pki.init_pki import generate


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root = tmp_path_factory.mktemp("trust")
    generate(root / "pki", 1)
    generate(root / "other", 1)  # a second, unrelated CA
    pubs = root / "pubs"
    shutil.copytree(root / "pki" / "public" / "publisher", pubs / "publisher")
    (pubs / "publisher2").mkdir()
    shutil.copy(root / "pki" / "public" / "rogue" / "sign.crt", pubs / "publisher2" / "sign.crt")
    (pubs / "empty").mkdir()
    return root, PublisherTrust.from_dir(pubs, root / "pki" / "ca-private" / "ca.crt")


def test_loads_ca_signed_publisher(pki):
    root, trust = pki
    sk = load_pem_private_key((root / "pki" / "publisher" / "publisher" / "sign.key").read_bytes(), None)
    assert trust.get("publisher").public_bytes_raw() == sk.public_key().public_bytes_raw()


def test_unknown_id_is_none(pki):
    assert pki[1].get("nobody") is None


def test_cert_from_other_ca_skipped(pki):
    root, _ = pki
    foreign = root / "foreign"
    shutil.copytree(root / "other" / "public" / "publisher", foreign / "publisher")  # CN matches
    trust = PublisherTrust.from_dir(foreign, root / "pki" / "ca-private" / "ca.crt")
    assert trust.get("publisher") is None


def test_cn_mismatch_skipped(pki):
    assert pki[1].get("publisher2") is None


def test_only_mounted_ids_trusted(pki):
    assert pki[1].get("rogue") is None
    assert pki[1].ids() == ["publisher"]
