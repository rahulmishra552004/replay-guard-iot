"""Shared settings, file locations and MQTT topic names."""
from __future__ import annotations

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = ROOT / "keys"
SETTINGS_FILE = ROOT / "config" / "settings.json"
DOOR_DB_PATH = ROOT / "door_system" / "storage" / "door.db"
ATTACKER_DB_PATH = ROOT / "attacker" / "storage" / "attacker.db"
RESULTS_DIR = ROOT / "evaluation" / "results"

DEFAULTS = {
    "broker_host": "127.0.0.1",
    "broker_port": 1883,
    "door_dashboard_port": 8000,
    "attacker_console_port": 8001,
    "seq_window": 32,            # size of the sliding window for message numbers
    "challenge_seconds": 10,     # how long a one-time challenge stays valid
    "auto_relock_seconds": 2,    # door locks itself again after this long
    "mosquitto_path": "",        # optional full path to mosquitto(.exe)
}


def load_settings() -> dict:
    """Read config/settings.json; environment variables override the broker address."""
    settings = dict(DEFAULTS)
    if SETTINGS_FILE.exists():
        settings.update(json.loads(SETTINGS_FILE.read_text()))
    if os.environ.get("RG_BROKER_HOST"):
        settings["broker_host"] = os.environ["RG_BROKER_HOST"]
    if os.environ.get("RG_BROKER_PORT"):
        settings["broker_port"] = int(os.environ["RG_BROKER_PORT"])
    return settings


# ---------------------------------------------------------------------------
# MQTT topics.  "lab/..." topics are the real IoT system.  "sim/..." topics
# only exist to tell the dashboard who really sent a message and whether the
# attacker is connected.  The lock never uses them.
# ---------------------------------------------------------------------------
DOOR = "lab/door1"
T_CHALLENGE_REQ = f"{DOOR}/challenge/request"
T_CHALLENGE = f"{DOOR}/challenge"
T_COMMAND = f"{DOOR}/command"
T_STATUS = f"{DOOR}/status"
T_EVENTS = f"{DOOR}/events"

T_SIM_TRUTH = "sim/truth"
T_SIM_ATTACKER_PRESENCE = "sim/presence/attacker"
