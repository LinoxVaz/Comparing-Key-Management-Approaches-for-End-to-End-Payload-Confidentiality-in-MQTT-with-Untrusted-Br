"""Broker-view capture file (S1a). Standard library only: the host-side evaluator reads it.

Raw records, length-prefixed, so a byte scan sees exactly what the broker delivered:
``u16 topic_len | topic (UTF-8) | u32 payload_len | payload`` repeated. Stored under
``results/<run_id>/capture/``, never among the event logs (keep the canary out of logs).
"""
from __future__ import annotations

import struct
from pathlib import Path

CAPTURE_DIR = "capture"
CAPTURE_FILE = "broker-view.bin"


def write_capture(path: Path, records: list[tuple[str, bytes]]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        for topic, payload in records:
            t = topic.encode("utf-8")
            fh.write(struct.pack(">H", len(t)) + t + struct.pack(">I", len(payload)) + payload)


def read_capture(path: Path) -> list[tuple[str, bytes]]:
    data = Path(path).read_bytes()
    out, i = [], 0
    while i < len(data):
        (tlen,) = struct.unpack_from(">H", data, i)
        i += 2
        topic = data[i:i + tlen].decode("utf-8")
        i += tlen
        (plen,) = struct.unpack_from(">I", data, i)
        i += 4
        out.append((topic, data[i:i + plen]))
        i += plen
    return out
