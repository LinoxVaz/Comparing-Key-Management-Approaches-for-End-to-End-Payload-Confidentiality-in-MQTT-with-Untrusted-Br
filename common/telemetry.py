"""Deterministic telemetry payload (spec §7.2).

The payload is compact JSON padded to exactly ``payload_bytes``. It carries a canary
string used by the S-suite; the canary must never be written to a log (log msg_id only).
"""
from __future__ import annotations

import json
import random
import uuid

CANARY_PREFIX = "CANARY-"
NAMESPACE_ZTT = uuid.UUID("6f1c2a52-8d3e-4b7a-9c1d-2e5f7a9b0c11")
_DEFAULT_SENSOR = "s0"


def msg_id_for(seed: int, seq: int) -> str:
    return str(uuid.uuid5(NAMESPACE_ZTT, f"{seed}:{seq}"))


def _value_for(seed: int, seq: int) -> float:
    return round(random.Random(f"{seed}:{seq}").uniform(0, 100), 3)


def _encode(run_id: str, msg_id: str, seq: int, sensor: str, value: float, pad: str) -> bytes:
    obj = {
        "msg_id": msg_id,
        "seq": seq,
        "sensor": sensor,
        "value": value,
        "canary": f"{CANARY_PREFIX}{run_id}-{seq}",
        "pad": pad,
    }
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def build_payload(run_id: str, seed: int, seq: int, payload_bytes: int,
                  sensor: str = _DEFAULT_SENSOR) -> bytes:
    msg_id = msg_id_for(seed, seq)
    value = _value_for(seed, seq)
    base = _encode(run_id, msg_id, seq, sensor, value, "")
    missing = payload_bytes - len(base)
    if missing < 0:
        raise ValueError(
            f"payload_bytes={payload_bytes} is smaller than the unpadded payload ({len(base)} bytes)"
        )
    return _encode(run_id, msg_id, seq, sensor, value, "x" * missing)


def parse_payload(data: bytes) -> dict:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"not a JSON payload: {exc}") from exc
    if not isinstance(obj, dict) or "msg_id" not in obj or "seq" not in obj:
        raise ValueError("payload is not a telemetry object")
    return obj


# Worst case: 64-char run_id, the largest uint64 seq and a 6-character value.
MIN_PAYLOAD_BYTES = len(
    _encode("r" * 64, msg_id_for(0, 0), 2**64 - 1, _DEFAULT_SENSOR, 99.999, "")
)
