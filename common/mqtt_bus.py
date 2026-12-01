"""Thin wrapper around paho-mqtt: connect, subscribe with handlers, publish."""
from __future__ import annotations

import json
import threading
import traceback
from typing import Callable

import paho.mqtt.client as mqtt

Handler = Callable[[str, bytes, bool], None]   # (topic, payload, retained)


class Bus:
    def __init__(self, client_id: str, host: str, port: int,
                 will: tuple[str, bytes | str, bool] | None = None,
                 on_connect: Callable[[], None] | None = None,
                 on_disconnect: Callable[[], None] | None = None):
        self.host, self.port = host, port
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        if will:
            self.client.will_set(will[0], will[1], qos=0, retain=will[2])
        self.client.reconnect_delay_set(1, 5)
        self._handlers: list[tuple[str, Handler]] = []
        self._connected = threading.Event()
        self._on_connect_cb = on_connect
        self._on_disconnect_cb = on_disconnect
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_message = self._on_message

    # ------------------------------------------------------------ handlers
    def subscribe(self, pattern: str, handler: Handler) -> None:
        self._handlers.append((pattern, handler))
        if self._connected.is_set():
            self.client.subscribe(pattern)

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            return
        for pattern in dict.fromkeys(p for p, _ in self._handlers):
            client.subscribe(pattern)
        self._connected.set()
        if self._on_connect_cb:
            self._on_connect_cb()

    def _on_disconnect(self, client, userdata, flags, reason_code, properties):
        self._connected.clear()
        if self._on_disconnect_cb:
            self._on_disconnect_cb()

    def _on_message(self, client, userdata, msg):
        for pattern, handler in self._handlers:
            if mqtt.topic_matches_sub(pattern, msg.topic):
                try:
                    handler(msg.topic, msg.payload, bool(msg.retain))
                except Exception:
                    traceback.print_exc()

    # ------------------------------------------------------------ actions
    def publish(self, topic: str, payload, retain: bool = False) -> None:
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload)
        if isinstance(payload, str):
            payload = payload.encode()
        self.client.publish(topic, payload, qos=0, retain=retain)

    def start(self) -> None:
        self.client.connect_async(self.host, self.port, keepalive=10)
        self.client.loop_start()

    def wait_connected(self, timeout: float = 10) -> bool:
        return self._connected.wait(timeout)

    @property
    def connected(self) -> bool:
        return self._connected.is_set()

    def stop(self) -> None:
        try:
            self.client.disconnect()
        finally:
            self.client.loop_stop()
