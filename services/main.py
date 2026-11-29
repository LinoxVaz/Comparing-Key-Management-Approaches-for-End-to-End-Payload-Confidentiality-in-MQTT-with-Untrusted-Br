"""Service entrypoint: one image for every service, selected by SERVICE (like ROLE for clients)."""
from __future__ import annotations

import os
from pathlib import Path

from common.config import load_config
from common.eventlog import EventLog
from services.http import serve


def main() -> None:
    service = os.environ["SERVICE"]
    container = os.environ.get("CONTAINER", service)
    cfg = load_config(Path(os.environ.get("CONFIG_PATH", "/config/config.yaml")))
    results = Path(os.environ.get("RESULTS_DIR", "/results"))
    identity = Path(os.environ.get("IDENTITY_ROOT", "/pki/self")) / container
    log = EventLog(results / f"{container}.jsonl", cfg.run_id, container, service)

    if service == "registry":
        from common.config import load_scenario
        from services.http import ServiceClient
        from services.registry.app import KEY_SERVICE_URL, AuthzTable, Notifier, create_app, run_scenario

        table = AuthzTable.from_config(cfg, Path("/pki/public"))
        scenario_path = Path(os.environ.get("SCENARIO_PATH", "/config/scenario.yaml"))
        events = load_scenario(scenario_path) if scenario_path.exists() else []
        url = KEY_SERVICE_URL.get(cfg.approach)
        notifier = Notifier(url, ServiceClient(url, identity, log.emit) if url else None, log.emit)
        app = create_app(table, log,
                         scenario=lambda: run_scenario(table, events, cfg, notifier, log.emit))
    elif service == "gk-server":
        from services.gk_server.app import build_app
        app = build_app(cfg, identity, log)
    elif service == "kas":
        from services.kas.app import build_app
        app = build_app(cfg, identity, log)
    elif service == "abe-authority":
        from services.abe_authority.app import build_app
        app = build_app(cfg, identity, log)
    else:
        raise SystemExit(f"unknown SERVICE {service!r}")
    serve(app, identity)


if __name__ == "__main__":
    main()
