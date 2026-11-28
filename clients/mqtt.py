"""paho-mqtt 2.x client construction shared by all client roles."""
from __future__ import annotations

import os
import threading
from pathlib import Path

import paho.mqtt.client as mqtt

from common.tls import client_ssl_context

MQTT_HOST = os.environ.get("MQTT_HOST", "mosquitto")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "8883"))


class MqttConnection:
    """One paho client with mTLS, auto-reconnect and a `connected` event."""

    def __init__(self, client_id: str, identity_dir: Path, on_connect_extra=None) -> None:
        self.connected = threading.Event()
        self._on_connect_extra = on_connect_extra
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                        protocol=mqtt.MQTTv311, clean_session=True)
        c.tls_set_context(client_ssl_context(identity_dir))
        c.max_inflight_messages_set(1000)
        c.max_queued_messages_set(0)  # unlimited local queue
        c.reconnect_delay_set(min_delay=0.2, max_delay=2)
        c.on_connect = self._on_connect
        c.on_disconnect = self._on_disconnect
        self.client = c

    def _on_connect(self, client, userdata, flags, reason_code, properties) -> None:
        if reason_code.is_failure:
            return
        self.connected.set()
        if self._on_connect_extra is not None:
            self._on_connect_extra(client)

    def _on_disconnect(self, client, userdata, flags, reason_code, properties) -> None:
        self.connected.clear()

    def start(self) -> None:
        self.client.connect_async(MQTT_HOST, MQTT_PORT, keepalive=30)
        self.client.loop_start()

    def stop(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()
