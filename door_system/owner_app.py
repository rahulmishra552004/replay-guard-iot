"""The owner's phone app (shown as a panel on the door dashboard).

It sends UNLOCK commands and answers the lock's one-time challenge.
"""
from __future__ import annotations

import json
import threading

from common.config import KEYS_DIR, T_CHALLENGE, T_CHALLENGE_REQ, T_COMMAND
from common.crypto_utils import load_private_key, load_psk, short_hash
from common.messages import CommandBuilder
from common.mqtt_bus import Bus

from .door_db import DoorDB

DEV = "owner-app"


class OwnerApp:
    def __init__(self, settings: dict, db: DoorDB, truth, emit):
        self.db, self.truth, self.emit = db, truth, emit
        self.signing_key = load_private_key(KEYS_DIR / "owner_app_private.pem")
        self.keys = load_psk(KEYS_DIR / "psk.bin")
        self._challenge: str | None = None
        self._challenge_event = threading.Event()
        self._send_lock = threading.Lock()
        self.builder = CommandBuilder(DEV, self.signing_key, db.next_owner_seq)

        self.bus = Bus("owner-app", settings["broker_host"], settings["broker_port"])
        self.bus.subscribe(T_CHALLENGE, self.on_challenge)

    def start(self) -> None:
        self.bus.start()

    def stop(self) -> None:
        self.bus.stop()

    def on_challenge(self, topic, payload, retained):
        if retained:
            return
        self._challenge = json.loads(payload).get("chal")
        self._challenge_event.set()

    def send_command(self, cmd: str) -> dict:
        with self._send_lock:
            prot = self.db.get_protections()
            chal = None
            if prot.challenge:
                self._challenge_event.clear()
                self.bus.publish(T_CHALLENGE_REQ, {"dev": DEV})
                if not self._challenge_event.wait(3):
                    return {"ok": False, "error": "The lock did not answer with a challenge. Is it running?"}
                chal = self._challenge
            wire, inner = self.builder.build(cmd, prot, self.keys, chal)
            self.truth.add(short_hash(wire), "owner", {"attack": None})
            self.bus.publish(T_COMMAND, wire)
            return {"ok": True, "cmd": cmd, "wire": wire.decode(), "inner": inner, "size": len(wire)}
