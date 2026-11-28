"""Subscriber pool (spec §5.3): N logical subscribers in one process.

Each logical subscriber has its own identity, MQTT client id, pipeline (and, from P2a, its
own key cache) and its own event log ``<container>-<logical_id>.jsonl``.
"""
from __future__ import annotations

import time
from pathlib import Path

from clients.mqtt import MqttConnection
from common.config import RunConfig
from common.eventlog import EventLog
from common.pipeline import Accepted, Rejected, make_pipeline
from common.schedule import wait_until_wall_ns

ROLE = "subscriber"
SUBSCRIPTION = "telemetry/#"


class LogicalSubscriber:
    def __init__(self, cfg: RunConfig, container: str, logical_id: str, identity_dir: Path,
                 results_dir: Path) -> None:
        self.log = EventLog(results_dir / f"{container}-{logical_id}.jsonl", cfg.run_id,
                            container, ROLE)
        self.pipeline = make_pipeline(cfg, ROLE)
        self.received = 0
        qos = cfg.qos
        self.conn = MqttConnection(logical_id, identity_dir,
                                   on_connect_extra=lambda c: c.subscribe(SUBSCRIPTION, qos=qos),
                                   on_event=self.log.emit)
        self.conn.client.on_message = self._on_message

    def _on_message(self, client, userdata, msg) -> None:
        ts_ns = time.time_ns()
        self.received += 1
        self.log.emit("received", ts_ns=ts_ns, topic=msg.topic, bytes=len(msg.payload))
        try:
            result = self.pipeline.unprotect(msg.topic, msg.payload)
        except Exception:  # fail closed
            result = Rejected("malformed")
        if isinstance(result, Accepted):
            self.log.emit("accepted", msg_id=result.msg_id, seq=result.seq,
                          publisher_id=result.publisher_id)
        else:
            self.log.emit("rejected", reason=result.reason)

    def start(self) -> None:
        self.log.start()
        self.log.emit("started")
        self.conn.start()

    def stop(self) -> None:
        self.conn.stop()
        self.log.emit("stopped", received=self.received)
        self.log.close()


def run(cfg: RunConfig, container: str, results_dir: Path, identity_root: Path) -> None:
    logical_ids = sorted(p.name for p in identity_root.iterdir() if p.is_dir())
    members = [LogicalSubscriber(cfg, container, lid, identity_root / lid, results_dir)
               for lid in logical_ids]
    for m in members:
        m.start()
    try:
        timeout = max(1.0, (cfg.t0_ns - time.time_ns()) / 1e9)
        for m in members:
            m.log.emit("connected" if m.conn.connected.wait(timeout=timeout)
                       else "connect_timeout")
        end_ns = cfg.t0_ns + int((cfg.duration_s + cfg.drain_s) * 1e9)
        wait_until_wall_ns(end_ns)
    finally:
        for m in members:
            m.stop()
