"""Host-side controller for one run (spec §5.1, §8).

The controller only talks to Docker (the `docker compose` CLI and the Docker SDK); it never
joins the testbed networks. Timed events come from the scenario file, not from here.
"""
from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:  # allow `python controller/run_experiment.py`
    sys.path.insert(0, str(REPO_ROOT))

from common.config import RunConfig, dump_config, load_config  # noqa: E402

PROJECT = "ztt"
COMPOSE_SERVICES = (
    "init-pki", "mosquitto", "registry", "gk-server", "abe-authority", "kas", "publisher",
    "sub-authorized", "sub-revoked", "sub-unauthorized", "rogue", "archive", "late-joiner",
)
EXPERIMENT_PROFILES = {"E0": None, "E1": "e1", "S": "s", "E2": "e2"}
DEFAULT_CPUS = 1.0


def make_run_id(cfg_fields: dict, now: dt.datetime) -> str:
    return f"{cfg_fields['experiment']}-{cfg_fields['approach']}-{now:%Y%m%dT%H%M%S}".lower()


def prepare_run(repo_root: Path, cfg: RunConfig, scenario: list[dict]) -> Path:
    run_dir = Path(repo_root) / "runs" / cfg.run_id
    for sub in ("pki", "mosquitto-data"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    (Path(repo_root) / "results" / cfg.run_id).mkdir(parents=True, exist_ok=True)
    dump_config(cfg, run_dir / "config.yaml")
    (run_dir / "scenario.yaml").write_text(yaml.safe_dump(scenario), encoding="utf-8")
    return run_dir


def set_t0(run_dir: Path, t0_ns: int) -> RunConfig:
    cfg = load_config(run_dir / "config.yaml").replace(t0_ns=t0_ns)
    dump_config(cfg, run_dir / "config.yaml")
    return cfg


def _env_name(service: str) -> str:
    return "CPUS_" + service.upper().replace("-", "_")


def compose_env(cfg: RunConfig) -> dict[str, str]:
    profiles = [] if cfg.approach == "tls_only" else [cfg.approach]
    if EXPERIMENT_PROFILES[cfg.experiment]:
        profiles.append(EXPERIMENT_PROFILES[cfg.experiment])
    env = {"RUN_ID": cfg.run_id, "COMPOSE_PROFILES": ",".join(profiles)}
    for service in COMPOSE_SERVICES:
        env[_env_name(service)] = str(float(cfg.cpu_limits.get(service, DEFAULT_CPUS)))
    return env


def compose(args: list[str], env: dict[str, str], check: bool = True,
            repo_root: Path = REPO_ROOT, capture: bool = True) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "-p", PROJECT, "-f", str(Path(repo_root) / "docker-compose.yml"),
           *args]
    return subprocess.run(cmd, env={**os.environ, **env}, cwd=repo_root, check=check,
                          capture_output=capture, text=True)
