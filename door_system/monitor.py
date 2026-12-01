"""Security monitor: watches every message, raises alarms, keeps the scoreboard,
and tells the dashboard what to animate.

Detection rules only use what is visible on the network.  The "truth" registry
(who really sent a message) is used only to colour the animation and fill in
the scoreboard, never to decide whether to raise an alarm.
"""
from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque

from common.config import (T_CHALLENGE, T_CHALLENGE_REQ, T_COMMAND, T_EVENTS, T_SIM_ATTACKER_PRESENCE,
                           T_SIM_TRUTH, T_STATUS)
from common.crypto_utils import short_hash
from common.mqtt_bus import Bus

from . import captions
from .door_db import DoorDB


class TruthRegistry:
    """Who really sent a message with a given fingerprint (simulation knowledge)."""

    MAX_AGE = 10.0   # the lock decides within milliseconds; older entries are stale

    def __init__(self):
        self._entries: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def add(self, msg_hash: str, sender: str, meta: dict | None = None) -> None:
        with self._lock:
            self._entries[msg_hash].append((time.time(), sender, meta or {}))

    def _fresh(self, msg_hash: str) -> deque:
        q = self._entries.get(msg_hash, deque())
        while q and time.time() - q[0][0] > self.MAX_AGE:
            q.popleft()
        return q

    def peek(self, msg_hash: str) -> tuple[str, dict]:
        with self._lock:
            q = self._fresh(msg_hash)
            return (q[0][1], q[0][2]) if q else ("unknown", {})

    def pop(self, msg_hash: str) -> tuple[str, dict]:
        with self._lock:
            q = self._fresh(msg_hash)
            if not q:
                return "unknown", {}
            _, sender, meta = q.popleft()
            return sender, meta

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _summary(payload: bytes) -> str:
    """Short label shown next to a moving message."""
    try:
        msg = json.loads(payload)
    except Exception:
        return "?"
    if "ct" in msg:
        return "encrypted"
    label = str(msg.get("cmd", "?"))
    if "seq" in msg:
        label += f" #{msg['seq']}"
    return label


class Monitor:
    def __init__(self, settings: dict, db: DoorDB, truth: TruthRegistry, emit):
        self.db, self.truth, self.emit = db, truth, emit
        self.lock_state = "UNKNOWN"
        self.attacker_online = False
        self.last_boot: dict | None = None
        self._seen_commands: dict[str, int] = defaultdict(int)
        self._rejections: deque = deque()
        self._last_burst_alert = 0.0
        self.bus = Bus("security-monitor", settings["broker_host"], settings["broker_port"],
                       on_connect=lambda: self.emit("broker", {"connected": True}),
                       on_disconnect=lambda: self.emit("broker", {"connected": False}))
        self.bus.subscribe("lab/#", self.on_lab)
        self.bus.subscribe("sim/#", self.on_sim)

    def start(self) -> None:
        self.bus.start()

    def stop(self) -> None:
        self.bus.stop()

    def reset(self) -> None:
        self._seen_commands.clear()
        self._rejections.clear()
        self.truth.clear()

    # ---------------------------------------------------------------- helpers
    def packet(self, route: list[str], kind: str, label: str, topic: str, payload: bytes | None = None,
               msg_hash: str | None = None) -> None:
        self.emit("packet", {
            "route": route, "kind": kind, "label": label, "topic": topic,
            "copy_to_attacker": self.attacker_online and topic.startswith("lab/"),
            "size": len(payload) if payload else 0, "hash": msg_hash,
            "payload": payload.decode(errors="replace")[:600] if payload else "",
        })

    def alert(self, rule: str, message: str, msg_hash: str | None = None) -> None:
        self.emit("alert", self.db.add_alert(rule, message, msg_hash))
        self.emit("scoreboard", self.db.scoreboard())

    # ---------------------------------------------------------------- lab/#
    def on_lab(self, topic, payload, retained):
        if topic == T_COMMAND:
            h = short_hash(payload)
            sender, _ = self.truth.peek(h)
            self.packet([sender if sender != "unknown" else "unknown", "server", "lock"], sender,
                        _summary(payload), topic, payload, msg_hash=h)
            self._seen_commands[h] += 1
            if self._seen_commands[h] > 1:
                self.alert("DUPLICATE", "Repeated message: this exact message was already seen "
                                        f"{self._seen_commands[h] - 1} time(s). Possible replay attack.", h)
        elif topic == T_CHALLENGE_REQ and not retained:
            self.packet(["owner", "server", "lock"], "owner", "question?", topic, payload)
        elif topic == T_CHALLENGE and not retained:
            self.packet(["lock", "server", "owner"], "lock", "challenge", topic, payload)
        elif topic == T_STATUS and payload:
            state = json.loads(payload).get("state", "UNKNOWN")
            if state != self.lock_state:
                self.lock_state = state
                self.emit("status", {"state": state})
        elif topic == T_EVENTS:
            self.on_lock_event(json.loads(payload))

    def on_lock_event(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "decision":
            self.on_decision(ev)
        elif kind == "boot":
            self.last_boot = ev
            self.emit("boot", ev)
        elif kind == "config":
            self.emit(kind, ev)

    def on_decision(self, ev: dict) -> None:
        sender, meta = self.truth.pop(ev.get("msg_hash"))
        attack = meta.get("attack")
        self.db.set_event_truth(ev["id"], sender, attack)

        reason = ev.get("reason")
        if ev.get("decision") == "REJECTED":
            now = time.time()
            self._rejections.append(now)
            while self._rejections and now - self._rejections[0] > 10:
                self._rejections.popleft()
            if len(self._rejections) >= 3 and now - self._last_burst_alert > 10:
                self._last_burst_alert = now
                self.alert("BURST", f"{len(self._rejections)} rejected messages in 10 seconds: attack in progress.")
        if reason == "TAMPERED":
            self.alert("TAMPERED", "A message with a broken tamper seal arrived.", ev.get("msg_hash"))

        self.emit("decision", {**ev, "true_sender": sender, "attack": attack, "attack_meta": meta,
                               "caption": captions.describe(ev, sender, meta)})
        self.emit("scoreboard", self.db.scoreboard())

    # ---------------------------------------------------------------- sim/#
    def on_sim(self, topic, payload, retained):
        if topic == T_SIM_TRUTH:
            msg = json.loads(payload)
            self.truth.add(msg["hash"], "attacker", {k: v for k, v in msg.items() if k != "hash"})
        elif topic == T_SIM_ATTACKER_PRESENCE:
            online = payload == b"online"
            if online != self.attacker_online:
                self.attacker_online = online
                self.emit("attacker_presence", {"online": online})
