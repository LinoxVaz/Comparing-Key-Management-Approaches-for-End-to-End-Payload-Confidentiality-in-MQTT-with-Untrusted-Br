"""Telemetry publisher: publishes on absolute deadlines t0 + k/rate (spec §8, §14)."""
from __future__ import annotations

import time
from pathlib import Path

from clients.aio import BackgroundLoop
from clients.mqtt import MqttConnection
from common.config import RunConfig
from common.eventlog import EventLog
from common.pipeline import RoleContext, make_sender
from common.schedule import Deadlines, wait_until_wall_ns
from common.telemetry import build_payload, msg_id_for

ROLE = "publisher"


def run(cfg: RunConfig, container: str, results_dir: Path, identity_root: Path) -> None:
    log = EventLog(results_dir / f"{container}.jsonl", cfg.run_id, container, ROLE)
    log.start()
    identity_dir = identity_root / container
    sender = make_sender(cfg, RoleContext(container, container, identity_dir, log.emit))
    provider = getattr(sender, "provider", None)
    bg = BackgroundLoop()
    if provider is not None:
        bg.start()
        bg.run(provider.start(), timeout=max(5.0, (cfg.t0_ns - time.time_ns()) / 1e9))
    conn = MqttConnection(container, identity_dir, on_event=log.emit)
    conn.start()
    log.emit("started")
    try:
        connected = conn.connected.wait(timeout=max(1.0, (cfg.t0_ns - time.time_ns()) / 1e9))
        # On timeout, publishes queue locally and are sent once connected.
        log.emit("connected" if connected else "connect_timeout")
        wait_until_wall_ns(cfg.t0_ns)
        infos = _publish_loop(cfg, conn, sender, log)
        unacked = _wait_for_acks(infos, cfg.drain_s)
        log.emit("stopped", published=len(infos), unacked=unacked)
    finally:
        conn.stop()
        if provider is not None:
            bg.run(provider.stop(), timeout=5)
            bg.stop()
        log.close()


def _publish_loop(cfg: RunConfig, conn: MqttConnection, sender, log: EventLog) -> list:
    deadlines = Deadlines(cfg.rate_hz, cfg.duration_s)
    client, topic = conn.client, cfg.topic
    # Anchor the schedule at t0, not at loop entry: a late start skips missed deadlines
    # instead of shifting the whole run.
    anchor = time.perf_counter() - (time.time_ns() - cfg.t0_ns) / 1e9
    infos = []
    k = 0
    while k < deadlines.count:
        elapsed = time.perf_counter() - anchor
        wait = deadlines.offset_s(k) - elapsed
        if wait > 0:
            time.sleep(wait)
            continue
        k, skipped = deadlines.next_due(elapsed, k)
        for s in range(k - skipped, k):
            log.emit("publish_skipped", seq=s)
        if k >= deadlines.count:
            break
        payload = build_payload(cfg.run_id, cfg.seed, k, cfg.payload_bytes)
        ts_ns = time.time_ns()  # before protect: end-to-end latency includes crypto
        data = sender.protect(topic, k, payload)
        infos.append(client.publish(topic, data, qos=cfg.qos))
        log.emit("published", ts_ns=ts_ns, msg_id=msg_id_for(cfg.seed, k), seq=k, topic=topic,
                 bytes=len(data))
        k += 1
    return infos


def _is_published(info) -> bool:
    # paho raises RuntimeError for messages queued while disconnected (MQTT_ERR_NO_CONN);
    # they are still sent after reconnect, so treat them as not yet acknowledged.
    try:
        return info.is_published()
    except (RuntimeError, ValueError):
        return False


def _wait_for_acks(infos: list, budget_s: float) -> int:
    deadline = time.monotonic() + budget_s
    for info in infos:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if not _is_published(info):
            try:
                info.wait_for_publish(timeout=remaining)
            except (RuntimeError, ValueError):
                pass
    return sum(1 for i in infos if not _is_published(i))
