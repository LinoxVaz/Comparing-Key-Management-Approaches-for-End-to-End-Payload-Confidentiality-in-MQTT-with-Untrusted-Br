"""Rogue client (spec §2, §9): an active adversary on the broker (data-net only).

- Recorder: subscribes to ``#`` and keeps every message it sees (= the broker's view, S1a);
  written raw to ``capture/broker-view.bin`` at the end.
- Parked session (S1b, user decision): a persistent session (clean_session=False) subscribed to
  ``#`` at QoS 1 and then disconnected, so the broker must store every later message in
  mosquitto.db - plaintext for tls_only, ciphertext otherwise.
- Injector (S3): after warm-up, mutates captured genuine messages (one per mutation, unique
  (publisher_id, seq) for correlation) and publishes them, logging each injection.
Nothing the rogue logs contains payload bytes (keep the canary out of logs).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from clients import rogue_mutations as rm
from clients.mqtt import MqttConnection
from common.capture import CAPTURE_DIR, CAPTURE_FILE, write_capture
from common.config import RunConfig
from common.eventlog import EventLog
from common.schedule import wait_until_wall_ns

ROLE = "rogue"
MOVED_TOPIC = "telemetry/s1"
MIN_BASE_SEQ = 10          # never reuse a seq that a key message (abe key_epoch) may carry
INJECT_SPACING_S = 0.5
SEQ_MODIFIED_BASE = 10**12


@dataclass(frozen=True)
class Injection:
    mutation: str
    topic: str
    payload: bytes
    publisher_id: str
    seq: int
    expected: str


def plan_injections(captured: list[tuple[str, bytes]], approach: str, rogue_key) -> list[Injection]:
    if approach == "tls_only":
        return []
    # Bases are the *most recent* genuine messages: every live subscriber has accepted them, so
    # the replay and moved-topic copies are real replays. Early messages may predate a member's
    # first key (pilot-s-gk-r01: the "replay" was that member's first delivery, and was accepted).
    bases, seen = [], set()
    for topic, data in reversed(captured):
        seq, pub = rm.outer_seq(data), rm.outer_publisher(data)
        if topic.startswith("telemetry/") and pub == "publisher" and seq is not None \
                and seq >= MIN_BASE_SEQ and seq not in seen:
            seen.add(seq)
            bases.append((topic, data, seq))
    names = list(rm.MUTATIONS)
    if len(bases) < len(names):
        return []
    plan = []
    for i, name in enumerate(names):
        topic, data, seq = bases[i]
        pub, out_topic = "publisher", topic
        if name == "ct_bitflip":
            payload = rm.ct_bitflip(data)
        elif name == "sig_bitflip":
            payload = rm.sig_bitflip(data)
        elif name == "seq_modified":
            seq = SEQ_MODIFIED_BASE + i
            payload = rm.seq_modified(data, seq)
        elif name == "kid_modified":
            payload = rm.kid_modified(data)
        elif name == "resigned_rogue":
            pub = "rogue"
            payload = rm.resign_as(data, rogue_key, "rogue")
        elif name == "forged_as_publisher":
            payload = rm.resign_as(data, rogue_key, "publisher")
        elif name == "moved_topic":
            out_topic, payload = MOVED_TOPIC, data
        else:  # replay
            payload = data
        plan.append(Injection(name, out_topic, payload, pub, seq, rm.MUTATIONS[name]))
    if approach == "abe":
        for topic, data in captured:
            if topic.startswith("keys/") and rm.outer_seq(data) is not None:
                name, expected = rm.KEY_MSG_AS_TELEMETRY
                plan.append(Injection(name, "telemetry/s0", data, rm.outer_publisher(data),
                                      rm.outer_seq(data), expected))
                break
    return plan


def run(cfg: RunConfig, container: str, results_dir: Path, identity_root: Path) -> None:
    log = EventLog(results_dir / f"{container}.jsonl", cfg.run_id, container, ROLE)
    log.start()
    identity_dir = identity_root / container
    rogue_key = load_pem_private_key((identity_dir / "sign.key").read_bytes(), None)
    captured: list[tuple[str, bytes]] = []
    lock = threading.Lock()
    log.emit("started")
    try:
        _park_store_session(identity_dir, log, timeout_s=max(5.0, (cfg.t0_ns - time.time_ns()) / 1e9))

        def on_message(client, userdata, msg):
            with lock:
                captured.append((msg.topic, bytes(msg.payload)))

        recorder = MqttConnection(container, identity_dir,
                                  on_connect_extra=lambda c: c.subscribe("#", qos=1),
                                  on_event=log.emit)
        recorder.client.on_message = on_message
        recorder.start()
        log.emit("recorder_subscribed" if recorder.subscribed.wait(15) else "subscribe_timeout")

        wait_until_wall_ns(cfg.t0_ns + int(max(cfg.warmup_s, 3.0) * 1e9))
        # A slow container start can leave the recorder with too few messages at the warm-up
        # deadline (pilot-s-abe-r01: captured=0). Keep capturing until the plan is possible, up
        # to mid-run, so the injections still have the second half to be delivered and logged.
        give_up_ns = cfg.t0_ns + int(max(cfg.warmup_s, cfg.duration_s / 2) * 1e9)
        while True:
            with lock:
                snapshot = list(captured)
            plan = plan_injections(snapshot, cfg.approach, rogue_key)
            if plan or cfg.approach == "tls_only" or time.time_ns() >= give_up_ns:
                break
            time.sleep(0.5)
        if not plan:
            log.emit("injection_skipped", reason="tls_only" if cfg.approach == "tls_only"
                     else "not_enough_captured", captured=len(snapshot))
        for inj in plan:
            recorder.client.publish(inj.topic, inj.payload, qos=1)
            log.emit("injected", mutation=inj.mutation, topic=inj.topic,
                     publisher_id=inj.publisher_id, seq=inj.seq, expected=inj.expected,
                     bytes=len(inj.payload))
            time.sleep(INJECT_SPACING_S)

        wait_until_wall_ns(cfg.t0_ns + int((cfg.duration_s + cfg.drain_s) * 1e9))
        recorder.stop()
        with lock:
            records = list(captured)
        write_capture(results_dir / CAPTURE_DIR / CAPTURE_FILE, records)
        log.emit("stopped", captured=len(records), injected=len(plan))
    finally:
        log.close()


def _park_store_session(identity_dir: Path, log: EventLog, timeout_s: float) -> None:
    """Persistent session subscribed to '#' at QoS 1, then disconnected: the broker must now
    queue (and persist) every message for it."""
    store = MqttConnection("rogue-store", identity_dir,
                           on_connect_extra=lambda c: c.subscribe("#", qos=1),
                           on_event=log.emit, clean_session=False)
    store.start()
    ok = store.subscribed.wait(timeout_s)
    store.stop()
    log.emit("store_session_parked" if ok else "store_session_failed")
