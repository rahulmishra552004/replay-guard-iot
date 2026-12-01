"""The attacker (Laptop B).

It connects to the same message server as everyone else, listens to every
"lab/..." message, stores them in attacker.db, and can re-send them later
(replay), change them (tamper) or make up new ones (forge).

The attacker has NO keys: nothing from the keys/ folder is used here.
"""
from __future__ import annotations

import json
import os
import time

from common.attacks import forge_payload, tamper_payload
from common.config import (ATTACKER_DB_PATH, T_CHALLENGE, T_CHALLENGE_REQ, T_COMMAND, T_EVENTS,
                           T_SIM_ATTACKER_PRESENCE, T_SIM_TRUTH, T_STATUS)
from common.crypto_utils import short_hash
from common.db import Database
from common.mqtt_bus import Bus

ATTACKER_SCHEMA = """
CREATE TABLE IF NOT EXISTS captured (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at  REAL NOT NULL,
    topic        TEXT NOT NULL,
    kind         TEXT NOT NULL,
    payload      BLOB NOT NULL,
    readable     INTEGER NOT NULL,         -- 0 if encrypted (cannot be read)
    summary      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attacks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    attack_type  TEXT NOT NULL,            -- replay | tamper | forge
    captured_id  INTEGER REFERENCES captured(id),
    payload_sent BLOB,
    msg_hash     TEXT,
    note         TEXT,
    result       TEXT,                     -- OPENED | BLOCKED | DONE | PENDING
    reason       TEXT
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

KINDS = {T_COMMAND: "Command", T_CHALLENGE: "Challenge", T_CHALLENGE_REQ: "Challenge request"}

PLAIN_REASONS = {
    "TAMPERED": "tamper seal broken", "REPLAY_SEQ": "message number already used",
    "REPLAY_NONCE": "one-time code already used", "BAD_CHALLENGE": "did not answer the lock's question",
    "MALFORMED": "invalid message", "BAD_COMMAND": "invalid command",
}


def describe_payload(topic: str, payload: bytes) -> tuple[bool, str]:
    """(readable?, short summary) of a captured message."""
    try:
        msg = json.loads(payload)
    except Exception:
        return True, payload[:60].decode(errors="replace")
    if not isinstance(msg, dict):
        return True, str(msg)[:60]
    if "ct" in msg:
        return False, f"Encrypted, cannot be read ({msg['ct'][:18]}…)"
    if topic == T_COMMAND:
        parts = [str(msg.get("cmd"))]
        if "seq" in msg:
            parts.append(f"#{msg['seq']}")
        if "mac" in msg:
            parts.append("sealed")
        if "chal" in msg:
            parts.append("signed answer")
        return True, " · ".join(parts)
    if topic == T_CHALLENGE:
        return True, f"question {msg.get('chal')}"
    return True, json.dumps(msg)[:60]


class Attacker:
    def __init__(self, host: str, port: int, emit):
        self.host, self.port, self.emit = host, port, emit
        self.db = Database(ATTACKER_DB_PATH, ATTACKER_SCHEMA)
        self.pending: dict[str, int] = {}          # message fingerprint -> attack id
        self.door_state = "UNKNOWN"
        self._last_retained: dict[str, bytes] = {}
        self.bus = Bus(f"attacker-{os.urandom(2).hex()}", host, port,
                       will=(T_SIM_ATTACKER_PRESENCE, b"offline", True),
                       on_connect=self._on_connect, on_disconnect=lambda: self.emit("connection", {"connected": False}))
        self.bus.subscribe("lab/#", self.on_lab)

    def _on_connect(self):
        self.bus.publish(T_SIM_ATTACKER_PRESENCE, b"online", retain=True)
        self.emit("connection", {"connected": True})

    def start(self):
        self.bus.start()

    def stop(self):
        self.bus.publish(T_SIM_ATTACKER_PRESENCE, b"offline", retain=True)
        time.sleep(0.2)
        self.bus.stop()

    # ---------------------------------------------------------------- state
    def captures(self, limit: int = 100) -> list[dict]:
        rows = self.db.query("SELECT id, captured_at, topic, kind, readable, summary, payload "
                             "FROM captured ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["payload"] = bytes(r["payload"]).decode(errors="replace")
        return rows

    def attacks(self, limit: int = 50) -> list[dict]:
        rows = self.db.query("SELECT * FROM attacks ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["payload_sent"] = bytes(r["payload_sent"]).decode(errors="replace") if r["payload_sent"] else None
        return rows

    def clear(self) -> None:
        self.db.execute("DELETE FROM captured")
        self.db.execute("DELETE FROM attacks")
        self.pending.clear()

    # ---------------------------------------------------------------- listening
    def on_lab(self, topic, payload, retained):
        if topic == T_EVENTS:
            self.on_lock_event(json.loads(payload))
            return
        if topic == T_STATUS:
            if payload:
                self.door_state = json.loads(payload).get("state", "UNKNOWN")
                self.emit("door", {"state": self.door_state})
            return
        if not payload or topic not in KINDS:
            return
        if retained:                                 # the broker may resend stored messages
            if self._last_retained.get(topic) == payload:
                return
            self._last_retained[topic] = payload
        readable, summary = describe_payload(topic, payload)
        cid = self.db.execute("INSERT INTO captured(captured_at, topic, kind, payload, readable, summary) "
                              "VALUES(?,?,?,?,?,?)", (time.time(), topic, KINDS[topic], payload, int(readable), summary))
        self.emit("captured", {"id": cid, "captured_at": time.time(), "topic": topic, "kind": KINDS[topic],
                               "readable": int(readable), "summary": summary, "payload": payload.decode(errors="replace")})

    def on_lock_event(self, ev: dict) -> None:
        if ev.get("type") != "decision":
            return
        aid = self.pending.pop(ev.get("msg_hash"), None)
        if aid is None:
            return
        opened = ev.get("decision") == "ACCEPTED"
        result = "OPENED" if opened else "BLOCKED"
        reason = None if opened else PLAIN_REASONS.get(ev.get("reason"), ev.get("reason"))
        self.db.execute("UPDATE attacks SET result=?, reason=? WHERE id=?", (result, reason, aid))
        self.emit("attack_result", {"id": aid, "result": result, "reason": reason, "code": ev.get("reason")})

    # ---------------------------------------------------------------- attacks
    def _log(self, attack_type: str, captured_id=None, payload: bytes | None = None, msg_hash=None,
             note: str = "", result: str = "PENDING") -> dict:
        aid = self.db.execute("INSERT INTO attacks(ts, attack_type, captured_id, payload_sent, msg_hash, note, result) "
                              "VALUES(?,?,?,?,?,?,?)", (time.time(), attack_type, captured_id, payload, msg_hash,
                                                        note, result))
        row = {"id": aid, "ts": time.time(), "attack_type": attack_type, "captured_id": captured_id,
               "payload_sent": payload.decode(errors="replace") if payload else None, "msg_hash": msg_hash,
               "note": note, "result": result, "reason": None}
        self.emit("attack", row)
        return row

    def _send_command(self, payload: bytes, attack: str, captured_id=None, note: str = "",
                      topic: str = T_COMMAND) -> dict:
        h = short_hash(payload)
        expects_answer = topic == T_COMMAND
        row = self._log(attack, captured_id, payload, h, note, "PENDING" if expects_answer else "DONE")
        if expects_answer:
            self.pending[h] = row["id"]
            # Simulation only: tell the dashboard this message is the attacker's (for colours/scoreboard).
            self.bus.publish(T_SIM_TRUTH, {"hash": h, "attack": attack})
        self.bus.publish(topic, payload)
        return row

    def _captured(self, cid: int) -> dict | None:
        row = self.db.one("SELECT * FROM captured WHERE id=?", (cid,))
        if row:
            row["payload"] = bytes(row["payload"])
        return row

    def replay(self, cid: int) -> dict:
        row = self._captured(cid)
        if not row:
            return {"ok": False, "error": "message not found"}
        return {"ok": True, "attack": self._send_command(row["payload"], "replay", cid, "re-sent unchanged",
                                                         row["topic"])}

    def tamper(self, cid: int) -> dict:
        row = self._captured(cid)
        if not row:
            return {"ok": False, "error": "message not found"}
        changed, note = tamper_payload(row["payload"])
        return {"ok": True, "attack": self._send_command(changed, "tamper", cid, note, row["topic"])}

    def forge(self) -> dict:
        return {"ok": True, "attack": self._send_command(forge_payload(), "forge", None,
                                                         "made-up UNLOCK with no protection fields")}
