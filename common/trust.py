"""Publisher trust (spec §7.1 step 1): which publisher_id maps to which Ed25519 key.

Subscribers mount only the public certificates of authorized publishers
(``/pki/publishers/<id>/sign.crt``). A certificate is trusted only if it verifies against the
CA, its CN equals the directory name (= publisher_id) and it carries an Ed25519 key. A rogue
holding its own CA-issued certificate is therefore still an unknown publisher.
"""
from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import NameOID


def _verified_key(cert_path: Path, ca: x509.Certificate, expected_cn: str) -> Ed25519PublicKey | None:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        if cert.issuer != ca.subject:
            return None
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                               ec.ECDSA(cert.signature_hash_algorithm))
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(cns) != 1 or cns[0].value != expected_cn:
            return None
        key = cert.public_key()
        return key if isinstance(key, Ed25519PublicKey) else None
    except Exception:
        return None


class PublisherTrust:
    def __init__(self, keys: dict[str, Ed25519PublicKey]) -> None:
        self._keys = dict(keys)

    def get(self, publisher_id: str) -> Ed25519PublicKey | None:
        return self._keys.get(publisher_id)

    def ids(self) -> list[str]:
        return sorted(self._keys)

    @classmethod
    def from_dir(cls, publishers_dir: Path, ca_cert: Path) -> "PublisherTrust":
        ca = x509.load_pem_x509_certificate(Path(ca_cert).read_bytes())
        keys = {}
        for d in sorted(Path(publishers_dir).iterdir()):
            cert_path = d / "sign.crt"
            if d.is_dir() and cert_path.is_file():
                key = _verified_key(cert_path, ca, d.name)
                if key is not None:
                    keys[d.name] = key
        return cls(keys)
