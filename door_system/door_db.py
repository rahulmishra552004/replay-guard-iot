"""door.db: storage for Laptop A (settings, restarts, events, alarms)."""
from __future__ import annotations

import json
import time

from common.config import DOOR_DB_PATH
from common.db import Database
from common.protections import Protections

DOOR_SCHEMA = """
CREATE TABLE IF NOT EXISTS settings  (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- Every time the lock process starts (startup, reset or crash)
CREATE TABLE IF NOT EXISTS boot_log (
    boot_no     INTEGER PRIMARY KEY AUTOINCREMENT,
    booted_at   REAL NOT NULL,
    reason      TEXT
);
-- Every decision the lock makes (audit log)
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    channel      TEXT NOT NULL,            -- 'mqtt'
    msg_hash     TEXT,
    cmd          TEXT,
    decision     TEXT NOT NULL,            -- 'ACCEPTED' | 'REJECTED'
    reason       TEXT,
    checks       TEXT,
    protections  TEXT,
    latency_ms   REAL,
    boot_no      INTEGER,
    detail       TEXT,
    true_sender  TEXT,                     -- filled in by the monitor (scoreboard only)
    attack       TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    rule      TEXT NOT NULL,
    message   TEXT NOT NULL,
    msg_hash  TEXT
);
"""


class DoorDB(Database):
    def __init__(self, path=DOOR_DB_PATH):
        super().__init__(path, DOOR_SCHEMA)

    # ------------------------------------------------------------ protections
    def get_protections(self) -> Protections:
        return Protections.from_dict(self.get_kv("settings", "protections", {}))

    def set_protections(self, prot: Protections) -> None:
        self.set_kv("settings", "protections", prot.to_dict())

    # ------------------------------------------------------------ owner app
    def next_owner_seq(self) -> int:
        with self.transaction() as conn:
            row = conn.execute("SELECT value FROM app_state WHERE key='owner_seq'").fetchone()
            seq = (json.loads(row["value"]) if row else 0) + 1
            conn.execute("INSERT INTO app_state(key, value) VALUES('owner_seq', ?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(seq),))
        return seq

    # ------------------------------------------------------------ boots
    def record_boot(self, reason: str) -> int:
        return self.execute("INSERT INTO boot_log(booted_at, reason) VALUES(?, ?)", (time.time(), reason))

    # ------------------------------------------------------------ events & alerts
    def add_event(self, ev: dict) -> int:
        return self.execute(
            "INSERT INTO events(ts, channel, msg_hash, cmd, decision, reason, checks, protections, "
            "latency_ms, boot_no, detail) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (ev["ts"], ev["channel"], ev.get("msg_hash"), ev.get("cmd"), ev["decision"], ev.get("reason"),
             json.dumps(ev.get("checks")), json.dumps(ev.get("protections")), ev.get("latency_ms"),
             ev.get("boot_no"), ev.get("detail")))

    def set_event_truth(self, event_id: int, sender: str, attack: str | None) -> None:
        self.execute("UPDATE events SET true_sender=?, attack=? WHERE id=?", (sender, attack, event_id))

    def add_alert(self, rule: str, message: str, msg_hash: str | None = None) -> dict:
        ts = time.time()
        aid = self.execute("INSERT INTO alerts(ts, rule, message, msg_hash) VALUES(?,?,?,?)",
                           (ts, rule, message, msg_hash))
        return {"id": aid, "ts": ts, "rule": rule, "message": message, "msg_hash": msg_hash}

    def recent_alerts(self, limit: int = 30) -> list[dict]:
        return self.query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    def scoreboard(self) -> dict:
        row = self.one(
            "SELECT COALESCE(SUM(true_sender='owner' AND decision='ACCEPTED'),0) AS owner_ok, "
            "COALESCE(SUM(true_sender='attacker' AND decision='REJECTED'),0) AS blocked, "
            "COALESCE(SUM(true_sender='attacker' AND decision='ACCEPTED'),0) AS succeeded FROM events")
        row["alarms"] = self.one("SELECT COUNT(*) AS n FROM alerts")["n"]
        return row

    # ------------------------------------------------------------ reset
    def reset_demo(self) -> None:
        """Start the demo again: clear the logs and the app's message counter."""
        with self.transaction() as conn:
            for table in ("events", "alerts"):
                conn.execute(f"DELETE FROM {table}")
            conn.execute("DELETE FROM app_state WHERE key='owner_seq'")
