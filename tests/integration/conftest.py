"""Docker Compose integration fixtures. Run on the host: `pytest -m integration`.

Set ZTT_SKIP_BUILD=1 when ztt-app:latest was already built (CI does this).
"""
from __future__ import annotations

import datetime as dt
import os
import subprocess

import pytest

from common.config import RunConfig
from controller.run_experiment import REPO_ROOT, compose, compose_env, make_run_id, prepare_run


def _docker_available() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True).returncode == 0
    except FileNotFoundError:
        return False


def pytest_collection_modifyitems(config, items):
    if _docker_available():
        return
    skip = pytest.mark.skip(reason="Docker daemon not available")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def app_image():
    if os.environ.get("ZTT_SKIP_BUILD") != "1":
        subprocess.run(["docker", "build", "-q", "-f", "docker/Dockerfile", "--target", "app",
                        "-t", "ztt-app:latest", "."], cwd=REPO_ROOT, check=True,
                       capture_output=True)
    return "ztt-app:latest"


def new_config(suffix: str, **overrides) -> RunConfig:
    fields = {"experiment": "E0", "approach": "tls_only"}
    run_id = f"{make_run_id(fields, dt.datetime.now())}-{suffix}"
    return RunConfig(run_id=run_id, **fields, **overrides)


@pytest.fixture(scope="module")
def broker_stack(app_image):
    cfg = new_config("broker", n_subscribers=1)
    run_dir = prepare_run(REPO_ROOT, cfg, [])
    env = compose_env(cfg)
    compose(["run", "--rm", "init-pki"], env)
    compose(["up", "-d", "mosquitto"], env)
    try:
        yield env, run_dir
    finally:
        compose(["down", "-v", "--remove-orphans"], env, check=False)
