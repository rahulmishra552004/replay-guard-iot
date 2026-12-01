"""Backup mode: run the door system AND the attacker console on one laptop.

    python run_solo.py

Door dashboard:   http://localhost:8000
Attacker console: http://localhost:8001
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import run_door  # noqa: E402
from common.config import load_settings  # noqa: E402


def main() -> None:
    settings = load_settings()
    attacker = None

    def start_attacker():
        nonlocal attacker
        if run_door.wait_for_port("127.0.0.1", settings["broker_port"], 30):
            attacker = subprocess.Popen([sys.executable, "run_attacker.py", "--broker", "127.0.0.1"], cwd=ROOT)

    import threading
    threading.Thread(target=start_attacker, daemon=True).start()
    try:
        run_door.main(sys.argv[1:])
    finally:
        if attacker:
            attacker.terminate()
            time.sleep(0.3)


if __name__ == "__main__":
    main()
