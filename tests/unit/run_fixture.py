"""Synthetic run directories for analysis tests: write logs exactly as the testbed does."""
from __future__ import annotations

import csv
import json
from pathlib import Path

T0 = 1_000_000_000_000_000_000  # ns
S = 1_000_000_000
MS = 1_000_000


def ts(seconds: float) -> int:
    return T0 + int(seconds * S)


class RunBuilder:
    def __init__(self, root: Path, run_id: str, approach="gk", experiment="E0", n=2,
                 duration_s=20, warmup_s=2, rotation_period_s=8, rate_hz=10, seed=1, **cfg):
        self.dir = Path(root) / run_id
        self.dir.mkdir(parents=True)
        self.config = {"run_id": run_id, "approach": approach, "experiment": experiment,
                       "n_subscribers": n, "duration_s": duration_s, "warmup_s": warmup_s,
                       "rotation_period_s": rotation_period_s, "rate_hz": rate_hz, "seed": seed,
                       "payload_bytes": 256, "kas_cache_ttl_s": cfg.pop("kas_cache_ttl_s", rotation_period_s),
                       "kas_rotate_on_revoke": cfg.pop("kas_rotate_on_revoke", False), "t0_ns": T0, **cfg}
        self.logs: dict[str, list[dict]] = {}
        self.resources: list[dict] = []

    def ev(self, log: str, event: str, at_s: float, **fields):
        self.logs.setdefault(log, []).append({"ts_ns": ts(at_s), "event": event, **fields})
        return self

    def member(self, i: int) -> str:
        return f"sub-authorized-sub-authorized-{i}"

    def publish(self, seq: int, at_s: float, latencies_ms: dict[int, float] | None, kid="gk:telemetry/s0:0:0"):
        """latencies_ms: member index -> latency; None/missing member = never accepted."""
        msg_id = f"m{seq}"
        self.ev("publisher", "published", at_s, msg_id=msg_id, seq=seq, topic="telemetry/s0", bytes=400)
        for i, lat in (latencies_ms or {}).items():
            self.ev(self.member(i), "accepted", at_s + lat / 1000, msg_id=msg_id, seq=seq,
                    publisher_id="publisher", kid=kid)
        return msg_id

    def resource(self, container: str, at_s: float, cpu: float, mem: int):
        self.resources.append({"ts_ns": ts(at_s), "container": container, "cpu_pct": cpu,
                               "mem_bytes": mem, "mem_limit": None})
        return self

    def security(self, rows: list[tuple[str, str]]):
        with (self.dir / "security.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["run_id", "approach", "test", "expected", "observed", "pass"])
            w.writeheader()
            for test, status in rows:
                w.writerow({"run_id": self.config["run_id"], "approach": self.config["approach"],
                            "test": test, "expected": "", "observed": "", "pass": status})
        return self

    def write(self, metadata=True, complete=True, exit_codes=None, scenario=None) -> Path:
        """complete=True mimics a finished run: every client log ends with `stopped` and the
        controller's result.json (exit codes) exists."""
        if metadata:
            (self.dir / "metadata.json").write_text(json.dumps(
                {"config": self.config, "t0_ns": T0, "scenario": scenario or []}))
        if complete:
            end = self.config["duration_s"] + 3
            clients = ["publisher"] + [self.member(i) for i in range(self.config["n_subscribers"])]
            if self.config["experiment"] == "E1":
                clients.append("sub-revoked-sub-revoked")
            for name in clients:
                if not any(e["event"] == "stopped" for e in self.logs.get(name, [])):
                    self.ev(name, "stopped", end)
            codes = exit_codes or {"publisher": 0, "sub-authorized": 0}
            (self.dir / "result.json").write_text(json.dumps(
                {"run_id": self.config["run_id"], "exit_codes": codes,
                 "ok": all(c == 0 for c in codes.values())}))
        for name, events in self.logs.items():
            with (self.dir / f"{name}.jsonl").open("w", encoding="utf-8") as fh:
                for e in events:
                    fh.write(json.dumps({"run_id": self.config["run_id"], "container": name.split("-sub")[0],
                                         "role": "x", **e}) + "\n")
        with (self.dir / "resources.jsonl").open("w", encoding="utf-8") as fh:
            for r in self.resources:
                fh.write(json.dumps(r) + "\n")
        return self.dir
