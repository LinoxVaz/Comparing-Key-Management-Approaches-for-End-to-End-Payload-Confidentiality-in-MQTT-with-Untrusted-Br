"""Key messages over the member's own MQTT connection (CP-ABE retained key topics, spec §6.2).

Key topics (``keys/<topic>/<kid>``) get their own paho callbacks, so telemetry still arrives
only through ``on_message``. Bytes are logged as control-plane traffic (ctrl_bytes convention:
application payload).
"""
from __future__ import annotations

import asyncio
from typing import Callable

KEY_QOS = 1
PEER = "broker"


class KeyChannel:
    def __init__(self, emit: Callable[..., None]) -> None:
        self._emit = emit
        self._conn = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind(self, conn, loop: asyncio.AbstractEventLoop | None) -> None:
        self._conn = conn
        self._loop = loop

    def publish_retained(self, topic: str, payload: bytes) -> None:
        self._conn.client.publish(topic, payload, qos=KEY_QOS, retain=True)
        self._emit("ctrl_bytes", direction="out", bytes=len(payload), peer=PEER, path=topic)

    async def fetch_retained(self, topic: str) -> bytes:
        """Subscribe to one key topic and return the first (retained) message on it."""
        loop = self._loop or asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()

        def on_key_message(client, userdata, msg) -> None:  # paho network thread
            payload = bytes(msg.payload)
            loop.call_soon_threadsafe(lambda: fut.done() or fut.set_result(payload))

        client = self._conn.client
        client.message_callback_add(topic, on_key_message)
        client.subscribe(topic, qos=KEY_QOS)
        try:
            payload = await fut
            self._emit("ctrl_bytes", direction="in", bytes=len(payload), peer=PEER, path=topic)
            return payload
        finally:
            client.unsubscribe(topic)
            client.message_callback_remove(topic)
