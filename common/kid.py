"""Key identifiers (spec §6): "{approach}:{topic}:{key_epoch}:{member_version}".

The kid travels in every message's Encrypt0 protected header, so each message is
self-describing (required for E2 historical access).
"""
from __future__ import annotations

from dataclasses import dataclass

from common.config import APPROACHES


@dataclass(frozen=True)
class Kid:
    approach: str
    topic: str
    key_epoch: int
    member_version: int

    def __str__(self) -> str:
        return f"{self.approach}:{self.topic}:{self.key_epoch}:{self.member_version}"


def make_kid(approach: str, topic: str, key_epoch: int, member_version: int) -> str:
    if key_epoch < 0 or member_version < 0:
        raise ValueError("key_epoch and member_version must be >= 0")
    return str(Kid(approach, topic, key_epoch, member_version))


def parse_kid(kid: str) -> Kid:
    parts = kid.split(":")
    if len(parts) != 4:
        raise ValueError(f"kid must have 4 ':'-separated parts, got {kid!r}")
    approach, topic, epoch, version = parts
    if approach not in APPROACHES:
        raise ValueError(f"unknown approach in kid {kid!r}")
    if not topic or not epoch.isdigit() or not version.isdigit():
        raise ValueError(f"malformed kid {kid!r}")
    return Kid(approach, topic, int(epoch), int(version))
