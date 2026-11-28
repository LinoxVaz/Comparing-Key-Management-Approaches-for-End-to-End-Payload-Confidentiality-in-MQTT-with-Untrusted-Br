"""M1: Mosquitto accepts only mTLS clients, exposes no plaintext port, and holds no key
material other than its own server key (spec §5.2, §5.4)."""
from __future__ import annotations

import textwrap

import pytest

from controller.run_experiment import compose

pytestmark = pytest.mark.integration

ID = "/pki/self/publisher"

_PRELUDE = textwrap.dedent(f"""
    import socket, ssl, time
    def ctx(with_cert):
        c = ssl.create_default_context(cafile="{ID}/ca.crt")
        c.minimum_version = ssl.TLSVersion.TLSv1_3
        if with_cert:
            c.load_cert_chain("{ID}/tls.crt", "{ID}/tls.key")
        return c
    def tcp(port):
        deadline = time.time() + 20
        while True:
            try:
                return socket.create_connection(("mosquitto", port), timeout=3)
            except OSError:
                if port != 8883 or time.time() > deadline:
                    raise
                time.sleep(0.5)
    # MQTT 3.1.1 CONNECT, client id "probe", clean session, keepalive 30
    CONNECT = bytes([0x10, 0x11, 0x00, 0x04]) + b"MQTT" + bytes([0x04, 0x02, 0x00, 0x1e, 0x00, 0x05]) + b"probe"
    def mqtt_connect(with_cert):
        s = ctx(with_cert).wrap_socket(tcp(8883), server_hostname="mosquitto")
        s.sendall(CONNECT)
        return s.recv(4)
""")


def _probe(env, body: str) -> str:
    script = _PRELUDE + textwrap.dedent(body)
    out = compose(["run", "--rm", "--no-deps", "--entrypoint", "python", "publisher", "-c", script],
                  env, check=False)
    return (out.stdout or "").strip().splitlines()[-1] if out.stdout.strip() else out.stderr


def test_mtls_client_connects(broker_stack):
    env, _ = broker_stack
    result = _probe(env, """
        ack = mqtt_connect(True)
        print("OK" if ack[:1] == b"\\x20" and ack[3:4] == b"\\x00" else f"BAD {ack!r}")
    """)
    assert result == "OK"


def test_client_without_cert_refused(broker_stack):
    env, _ = broker_stack
    result = _probe(env, """
        try:
            ack = mqtt_connect(False)
            print("ACCEPTED" if ack else "REFUSED")
        except (ssl.SSLError, ConnectionError, OSError):
            print("REFUSED")
    """)
    assert result == "REFUSED"


def test_no_plaintext_listener(broker_stack):
    env, _ = broker_stack
    result = _probe(env, """
        tcp(8883).close()  # broker is up
        try:
            tcp(1883).close()
            print("OPEN")
        except OSError:
            print("CLOSED")
    """)
    assert result == "CLOSED"


def test_mosquitto_secrets_isolation(broker_stack):
    env, _ = broker_stack
    out = compose(["exec", "-T", "mosquitto", "find", "/", "-name", "*.key",
                   "-not", "-path", "/proc/*", "-not", "-path", "/sys/*"], env, check=False)
    keys = sorted(l for l in out.stdout.splitlines() if l.strip())
    assert keys == ["/mosquitto/certs/tls.key"]


@pytest.mark.parametrize("service", ["registry", "gk-server"])
def test_services_hold_only_their_own_private_keys(gk_stack, service):
    env, _ = gk_stack
    out = compose(["exec", "-T", service, "grep", "-rl", "PRIVATE KEY", "/pki"], env, check=False)
    found = sorted(l for l in out.stdout.splitlines() if l.strip())
    assert found == [f"/pki/self/{service}/{n}.key" for n in ("sign", "tls", "wrap")]
