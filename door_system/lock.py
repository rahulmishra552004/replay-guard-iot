"""The door lock (the IoT device).

It runs as its own process.  When it stops, everything held in memory is lost;
run_door.py restarts it.

    python -m door_system.lock --boot-reason startup
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.config import (KEYS_DIR, T_CHALLENGE, T_CHALLENGE_REQ, T_COMMAND, T_EVENTS,  # noqa: E402
                           T_STATUS, load_settings)
from common.crypto_utils import load_psk, load_public_key, short_hash  # noqa: E402
from common.messages import CommandVerifier  # noqa: E402
from common.mqtt_bus import Bus  # noqa: E402

from door_system.door_db import DoorDB  # noqa: E402


class DoorLock:
    def __init__(self, settings: dict, boot_reason: str):
        self.settings = settings
        self.db = DoorDB()
        self.prot = self.db.get_protections()
        self.boot_reason = boot_reason
        self.boot_no = self.db.record_boot(boot_reason)
        self.boot_time = time.time()

        self.owner_public = load_public_key(KEYS_DIR / "owner_app_public.pem")
        self.keys = load_psk(KEYS_DIR / "psk.bin")

        # Freshly booted: the lists of used message numbers and one-time codes are empty.
        self.verifier = CommandVerifier(self.owner_public, settings["seq_window"], settings["challenge_seconds"])

        self.state = "LOCKED"
        self._relock_timer: threading.Timer | None = None
        self._mutex = threading.RLock()

        self.bus = Bus("door-lock", settings["broker_host"], settings["broker_port"],
                       will=(T_STATUS, json.dumps({"state": "OFFLINE"}), True))
        self.bus.subscribe(T_COMMAND, self.on_command)
        self.bus.subscribe(T_CHALLENGE_REQ, self.on_challenge_request)

    # ================================================================ helpers
    def publish_event(self, event: dict) -> None:
        event.setdefault("ts", time.time())
        event["boot_no"] = self.boot_no
        event["boot_reason"] = self.boot_reason
        event["uptime"] = round(time.time() - self.boot_time, 1)
        self.bus.publish(T_EVENTS, event)

    def set_state(self, state: str) -> None:
        self.state = state
        self.bus.publish(T_STATUS, {"state": state, "boot_no": self.boot_no}, retain=True)

    def unlock(self) -> None:
        """Open the door, then lock it again automatically after a few seconds."""
        if self._relock_timer:
            self._relock_timer.cancel()
        self.set_state("UNLOCKED")
        self._relock_timer = threading.Timer(self.settings["auto_relock_seconds"], self.set_state, ("LOCKED",))
        self._relock_timer.daemon = True
        self._relock_timer.start()

    def record_decision(self, payload_hash: str, accepted: bool, reason, checks, detail,
                        info, latency_ms, cmd, raw: str, inner) -> None:
        event = {"type": "decision", "ts": time.time(), "channel": "mqtt", "msg_hash": payload_hash,
                 "cmd": cmd, "decision": "ACCEPTED" if accepted else "REJECTED", "reason": reason,
                 "checks": checks, "detail": detail, "info": info, "protections": self.prot.to_dict(),
                 "latency_ms": round(latency_ms, 3), "raw": raw[:1500], "inner": inner}
        event["boot_no"] = self.boot_no
        event["id"] = self.db.add_event(event)
        self.publish_event(event)

    # ================================================================ handlers
    def on_command(self, topic, payload, retained):
        if retained:
            return
        with self._mutex:
            start = time.perf_counter()
            result = self.verifier.verify(payload, self.prot, self.keys)
            latency = (time.perf_counter() - start) * 1000
            if result.accepted:
                self.unlock()
            self.record_decision(short_hash(payload), result.accepted, result.reason, result.checks,
                                 result.detail, result.info, latency, result.info.get("cmd"),
                                 payload.decode(errors="replace"), result.inner)

    def on_challenge_request(self, topic, payload, retained):
        if retained or not self.prot.challenge:
            return
        with self._mutex:
            chal, valid_for = self.verifier.issue_challenge()
        self.bus.publish(T_CHALLENGE, {"chal": chal, "valid_for": valid_for})

    # ---------------------------------------------------------------- main loop
    def run(self) -> None:
        self.bus.start()
        if not self.bus.wait_connected(15):
            print("[lock] cannot reach the MQTT broker", flush=True)
            sys.exit(1)
        self.set_state("LOCKED")
        self.publish_event({"type": "boot", "reason": self.boot_reason})
        print(f"[lock] boot #{self.boot_no} ({self.boot_reason})", flush=True)

        while True:                      # pick up protection changes made on the dashboard
            time.sleep(0.5)
            new = self.db.get_protections()
            if new == self.prot:
                continue
            self.prot = new
            self.publish_event({"type": "config", "protections": new.to_dict()})


def exit_when_parent_exits() -> None:
    """run_door.py keeps our stdin open; when it stops (even if killed), stdin closes and we stop too.
    This prevents an orphaned lock from running on after the demo is closed."""
    try:
        sys.stdin.buffer.read()
    except Exception:
        pass
    os._exit(0)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--boot-reason", default="startup")
    parser.add_argument("--watch-parent", action="store_true", help="exit when the parent process exits")
    args = parser.parse_args()
    if args.watch_parent:
        threading.Thread(target=exit_when_parent_exits, daemon=True).start()
    DoorLock(load_settings(), args.boot_reason).run()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
