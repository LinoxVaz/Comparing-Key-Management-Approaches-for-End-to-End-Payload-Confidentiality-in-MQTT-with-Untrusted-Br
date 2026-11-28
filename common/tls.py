"""mTLS client context shared by every client role (spec §5.4: TLS 1.3, CA-verified)."""
from __future__ import annotations

import ssl
from pathlib import Path


def client_ssl_context(identity_dir: Path) -> ssl.SSLContext:
    d = Path(identity_dir)
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(d / "ca.crt"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(str(d / "tls.crt"), str(d / "tls.key"))
    return ctx
