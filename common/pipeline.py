"""The single payload pipeline (fairness rule 1).

Approaches differ only through KeyProviders (from P2a). ``tls_only`` uses the plaintext
pipeline: the same JSON over the same mTLS connection, no COSE (spec §7.3).
"""
from __future__ import annotations

from dataclasses import dataclass

from common.config import RunConfig
from common.telemetry import parse_payload

REJECT_REASONS = ("bad_signature", "unknown_publisher", "replay", "key_unavailable",
                  "key_denied", "decrypt_failed", "malformed")


@dataclass(frozen=True)
class Accepted:
    msg_id: str
    seq: int
    publisher_id: str


@dataclass(frozen=True)
class Rejected:
    reason: str

    def __post_init__(self) -> None:
        if self.reason not in REJECT_REASONS:
            raise ValueError(f"unknown rejection reason {self.reason!r}")


class PlaintextPipeline:
    publisher_id = "publisher"

    def protect(self, topic: str, seq: int, plaintext: bytes) -> bytes:
        return plaintext

    def unprotect(self, topic: str, data: bytes) -> Accepted | Rejected:
        try:
            p = parse_payload(data)
            return Accepted(msg_id=str(p["msg_id"]), seq=int(p["seq"]),
                            publisher_id=self.publisher_id)
        except Exception:
            return Rejected("malformed")


def make_pipeline(cfg: RunConfig, role: str):
    if cfg.approach == "tls_only":
        return PlaintextPipeline()
    raise NotImplementedError(f"approach {cfg.approach!r} arrives in a later phase")
