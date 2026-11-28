"""Roles entrypoint: one image for every client role, selected by ROLE (fairness rule 3)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from common.config import load_config

IDENTITY_ROOT = Path(os.environ.get("IDENTITY_ROOT", "/pki/self"))


def main() -> int:
    role = os.environ["ROLE"]
    container = os.environ["CONTAINER"]
    cfg = load_config(Path(os.environ.get("CONFIG_PATH", "/config/config.yaml")))
    results_dir = Path(os.environ.get("RESULTS_DIR", "/results"))
    if cfg.t0_ns is None:
        raise SystemExit("config has no t0_ns; the controller must set it before start")

    if role == "publisher":
        from clients import publisher
        publisher.run(cfg, container, results_dir, IDENTITY_ROOT)
    elif role == "subscriber":
        from clients import subscriber
        subscriber.run(cfg, container, results_dir, IDENTITY_ROOT)
    else:
        raise SystemExit(f"unknown ROLE {role!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
