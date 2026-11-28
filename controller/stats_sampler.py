"""1 Hz `docker stats` sampling through the Docker SDK (spec §10.2).

One streaming thread per container of the compose project. Each sample becomes one line of
``resources.jsonl``: {ts_ns, container (compose service), cpu_pct, mem_bytes, mem_limit}.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"


def cpu_percent(stats: dict) -> float | None:
    try:
        cpu, pre = stats["cpu_stats"], stats["precpu_stats"]
        d_total = cpu["cpu_usage"]["total_usage"] - pre["cpu_usage"]["total_usage"]
        d_system = cpu["system_cpu_usage"] - pre["system_cpu_usage"]
        online = cpu.get("online_cpus") or len(cpu["cpu_usage"].get("percpu_usage") or [1])
    except (KeyError, TypeError):
        return None
    if d_system <= 0:
        return None
    return d_total / d_system * online * 100.0


def mem_bytes(stats: dict) -> int:
    mem = stats.get("memory_stats") or {}
    usage = mem.get("usage", 0)
    inner = mem.get("stats") or {}
    if "inactive_file" in inner:
        return usage - inner["inactive_file"]
    return usage - inner.get("cache", 0)


class StatsSampler:
    def __init__(self, client, project: str, out_path: Path, discover_interval_s: float = 2.0):
        self._client = client
        self._project = project
        self._out = Path(out_path)
        self._interval = discover_interval_s
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._threads: dict[str, threading.Thread] = {}
        self._fh = None
        self._discoverer: threading.Thread | None = None

    def start(self) -> None:
        self._fh = self._out.open("a", encoding="utf-8")
        self._discoverer = threading.Thread(target=self._discover_loop, daemon=True)
        self._discoverer.start()

    def stop(self) -> None:
        self._stop.set()
        if self._discoverer is not None:
            self._discoverer.join()
        for t in list(self._threads.values()):
            t.join(timeout=5)
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None

    def _discover_loop(self) -> None:
        while not self._stop.is_set():
            try:
                containers = self._client.containers.list(
                    filters={"label": f"{PROJECT_LABEL}={self._project}"})
            except Exception:
                containers = []
            for c in containers:
                if c.id not in self._threads:
                    t = threading.Thread(target=self._sample, args=(c,), daemon=True)
                    self._threads[c.id] = t
                    t.start()
            self._stop.wait(self._interval)

    def _sample(self, container) -> None:
        service = container.labels.get(SERVICE_LABEL, container.name)
        try:
            for stats in container.stats(stream=True, decode=True):
                if self._stop.is_set():
                    break
                pct = cpu_percent(stats)
                if pct is None:
                    continue
                rec = {
                    "ts_ns": time.time_ns(),
                    "container": service,
                    "cpu_pct": round(pct, 3),
                    "mem_bytes": mem_bytes(stats),
                    "mem_limit": (stats.get("memory_stats") or {}).get("limit"),
                }
                with self._lock:
                    if self._fh is None:
                        break
                    self._fh.write(json.dumps(rec) + "\n")
        except Exception:
            # Container exited or the stream broke; stop sampling it.
            return
