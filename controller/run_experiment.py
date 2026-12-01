"""Host-side controller for one run (spec §5.1, §8).

The controller only talks to Docker (the `docker compose` CLI and the Docker SDK); it never
joins the testbed networks. Timed events come from the scenario file, not from here.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:  # allow `python controller/run_experiment.py`
    sys.path.insert(0, str(REPO_ROOT))

from common.config import (  # noqa: E402
    KNOWN_SERVICES,
    RunConfig,
    config_from_dict,
    dump_config,
    load_config,
    load_scenario,
)
from controller.stats_sampler import PROJECT_LABEL, SERVICE_LABEL, StatsSampler  # noqa: E402

PROJECT = "ztt"
COMPOSE_SERVICES = KNOWN_SERVICES
EXPERIMENT_PROFILES = {"E0": None, "E1": "e1", "S": "s", "E2": "e2"}
ALL_PROFILES = ("init", "gk", "kas", "abe", "e1", "s", "e2")
DEFAULT_CPUS = 1.0


def make_run_id(cfg_fields: dict, now: dt.datetime) -> str:
    return f"{cfg_fields['experiment']}-{cfg_fields['approach']}-{now:%Y%m%dT%H%M%S}".lower()


def _supersede(path: Path) -> None:
    """A run id that is run again (resumed matrix, --no-resume) must start with clean logs:
    event logs are appended to, so reusing the directory would mix two runs. The previous
    attempt is kept under <parent>/_superseded/<run_id>-<timestamp>/, never deleted."""
    if path.exists():
        dest = path.parent / "_superseded" / f"{path.name}-{dt.datetime.now():%Y%m%dT%H%M%S%f}"
        dest.parent.mkdir(parents=True, exist_ok=True)
        path.rename(dest)


def prepare_run(repo_root: Path, cfg: RunConfig, scenario: list[dict]) -> Path:
    _supersede(Path(repo_root) / "runs" / cfg.run_id)
    _supersede(Path(repo_root) / "results" / cfg.run_id)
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


# ---------------------------------------------------------------------------
# One full run
# ---------------------------------------------------------------------------
BROKER_SERVICE = "mosquitto"
IMAGES = ("ztt-app:latest", "eclipse-mosquitto:2@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4")


@dataclass
class RunResult:
    run_id: str
    exit_codes: dict[str, int] = field(default_factory=dict)
    security: list[dict] | None = None  # S runs: the rows written to security.csv

    @property
    def ok(self) -> bool:
        return bool(self.exit_codes) and all(code == 0 for code in self.exit_codes.values())


def _metadata(client, cfg: RunConfig, scenario: list[dict] | None = None) -> dict:
    images = {}
    for name in IMAGES:
        try:
            images[name] = client.images.get(name).id
        except Exception:
            images[name] = None
    return {
        "host": {"platform": platform.platform(), "machine": platform.machine(),
                 "cpu_count": os.cpu_count(), "python": platform.python_version()},
        # On Docker Desktop the containers run in a VM: record what they actually get.
        "docker": _docker_info(client),
        "images": images,
        "t0_ns": cfg.t0_ns,
        "config": asdict(cfg),
        "scenario": scenario or [],
    }


def _docker_info(client) -> dict:
    info = client.info()
    return {"version": client.version().get("Version"), "ncpu": info.get("NCPU"),
            "mem_total": info.get("MemTotal"), "kernel": info.get("KernelVersion"),
            "os": info.get("OperatingSystem"), "cgroup_version": info.get("CgroupVersion")}


CLIENT_SERVICES = ("publisher", "sub-authorized", "sub-revoked", "sub-unauthorized", "rogue",
                   "archive", "late-joiner")


def _service_containers(client) -> list:
    found = client.containers.list(all=True, filters={"label": f"{PROJECT_LABEL}={PROJECT}"})
    return [c for c in found if c.labels.get(SERVICE_LABEL) not in CLIENT_SERVICES
            and c.labels.get(SERVICE_LABEL) != "init-pki"]


def _client_containers(client) -> list:
    """Clients finish on their own at t0 + duration + drain; services run until stopped."""
    found = client.containers.list(all=True, filters={"label": f"{PROJECT_LABEL}={PROJECT}"})
    return [c for c in found if c.labels.get(SERVICE_LABEL) in CLIENT_SERVICES]


def run(cfg: RunConfig, scenario: list[dict], repo_root: Path = REPO_ROOT,
        startup_margin_s: float = 30.0) -> RunResult:
    import docker

    client = docker.from_env()
    # A previous run killed mid-way may have left containers (of any profile) running; they
    # would be sampled and compete for CPU. Remove them before starting.
    compose(["down", "-v", "--remove-orphans"],
            {**compose_env(cfg), "COMPOSE_PROFILES": ",".join(ALL_PROFILES)},
            check=False, repo_root=repo_root)
    run_dir = prepare_run(repo_root, cfg, scenario)
    results_dir = Path(repo_root) / "results" / cfg.run_id
    env = compose_env(cfg)
    result = RunResult(cfg.run_id)
    sampler = None
    try:
        compose(["run", "--rm", "init-pki"], env, repo_root=repo_root)
        cfg = set_t0(run_dir, time.time_ns() + int(startup_margin_s * 1e9))
        (results_dir / "metadata.json").write_text(
            json.dumps(_metadata(client, cfg, scenario), indent=2), encoding="utf-8")
        compose(["up", "-d", "--no-build"], env, repo_root=repo_root)
        sampler = StatsSampler(client, PROJECT, results_dir / "resources.jsonl")
        sampler.start()
        deadline = time.monotonic() + startup_margin_s + cfg.duration_s + cfg.drain_s + 60
        for c in _client_containers(client):
            remaining = max(1.0, deadline - time.monotonic())
            status = c.wait(timeout=remaining)
            result.exit_codes[c.labels[SERVICE_LABEL]] = int(status.get("StatusCode", -1))
        # A service (registry, key service, broker) that died during the run invalidates it.
        for c in _service_containers(client):
            c.reload()
            if c.status != "running":
                result.exit_codes[c.labels[SERVICE_LABEL]] = int(c.attrs["State"].get("ExitCode", -1)) or -1
    finally:
        if sampler is not None:
            sampler.stop()
        # SIGTERM lets services (registry, key services) flush their event logs.
        compose(["stop", "-t", "10"], env, check=False, repo_root=repo_root)
        logs = compose(["logs", "--no-color"], env, check=False, repo_root=repo_root)
        (results_dir / "compose.log").write_text((logs.stdout or "") + (logs.stderr or ""),
                                                 encoding="utf-8")
        compose(["down", "-v", "--remove-orphans"], env, check=False, repo_root=repo_root)
    if cfg.experiment == "S":  # the broker saved mosquitto.db on its SIGTERM (compose stop)
        from controller.security import evaluate, scan_db_in_container, write_csv

        db_scan = scan_db_in_container(run_dir, cfg.run_id)
        result.security = evaluate(results_dir, cfg.approach, cfg.run_id, db_scan,
                                   n_subscribers=cfg.n_subscribers)
        write_csv(result.security, results_dir / "security.csv")
    # Completion marker: the analysis only trusts runs that got here (DECISIONS P7).
    (results_dir / "result.json").write_text(json.dumps(
        {"run_id": cfg.run_id, "exit_codes": result.exit_codes, "ok": result.ok,
         "finished_ns": time.time_ns()}, indent=2), encoding="utf-8")
    return result


def _parse_sets(pairs: list[str]) -> dict:
    out = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise SystemExit(f"--set expects key=value, got {pair!r}")
        out[key.strip()] = yaml.safe_load(value)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run one experiment end to end")
    ap.add_argument("--approach", required=True)
    ap.add_argument("--experiment", default="E0")
    ap.add_argument("--set", dest="sets", action="append", default=[], metavar="KEY=VALUE",
                    help="override a config field, e.g. --set rate_hz=20")
    ap.add_argument("--scenario", type=Path, help="scenario YAML (list of timed events)")
    ap.add_argument("--run-id")
    ap.add_argument("--startup-margin", type=float, default=30.0)
    ap.add_argument("--build", action="store_true", help="build ztt-app:latest first")
    args = ap.parse_args(argv)

    fields = {"approach": args.approach, "experiment": args.experiment, **_parse_sets(args.sets)}
    fields["run_id"] = args.run_id or fields.get("run_id") or make_run_id(fields, dt.datetime.now())
    cfg = config_from_dict(fields)
    scenario = load_scenario(args.scenario) if args.scenario else []
    if args.build:
        compose(["build"], compose_env(cfg), capture=False)
    result = run(cfg, scenario, startup_margin_s=args.startup_margin)
    sys.stdout.write(f"{result.run_id}: {'OK' if result.ok else 'FAILED'} {result.exit_codes}\n")
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
