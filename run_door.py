"""Laptop A: start the door system.

    python run_door.py

Starts the MQTT broker (Mosquitto if installed, otherwise the built-in one),
the door lock (as its own process), the owner's app, the security monitor,
and the dashboard at http://localhost:8000
"""
from __future__ import annotations

import argparse
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from common.config import load_settings  # noqa: E402
from scripts.setup_keys import ensure_keys  # noqa: E402


def port_open(host: str, port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def wait_for_port(host: str, port: int, timeout: float = 15) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if port_open(host, port):
            return True
        time.sleep(0.2)
    return False


def lan_addresses() -> list[str]:
    """This laptop's address(es) on the local network, for the attacker laptop to use."""
    found = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))      # no packet is sent; only picks the outgoing interface
            found.add(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    return sorted(a for a in found if not a.startswith("127."))


def start_broker(mode: str, port: int, settings: dict):
    if port_open("127.0.0.1", port):
        print(f"[broker] an MQTT broker is already running on port {port}; using it")
        return None
    exe = None
    if mode in ("auto", "mosquitto"):
        exe = settings.get("mosquitto_path") or shutil.which("mosquitto")
    if mode == "mosquitto" and not exe:
        sys.exit("Mosquitto not found. Install it or set mosquitto_path in config/settings.json.")
    if exe:
        conf = ROOT / "mosquitto" / "mosquitto.conf"
        if port != 1883:
            text = conf.read_text().replace("listener 1883", f"listener {port}")
            tmp = Path(tempfile.mkdtemp()) / "mosquitto.conf"
            tmp.write_text(text)
            conf = tmp
        print(f"[broker] starting Mosquitto ({exe}) on port {port}")
        proc = subprocess.Popen([exe, "-c", str(conf)])
    else:
        print(f"[broker] Mosquitto not found; starting the built-in Python broker on port {port}")
        proc = subprocess.Popen([sys.executable, "-m", "common.broker", "--port", str(port)], cwd=ROOT)
    if not wait_for_port("127.0.0.1", port):
        proc.terminate()
        sys.exit("The MQTT broker did not start.")
    return proc


class LockSupervisor:
    """Runs the lock process and restarts it if it stops."""

    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self._stopping = False
        self._restart: tuple[str, callable] | None = None
        self._between_done = threading.Event()

    def _spawn(self, reason: str) -> subprocess.Popen:
        # stdin is a pipe that stays open while we run; the lock exits when it closes.
        return subprocess.Popen([sys.executable, "-m", "door_system.lock", "--boot-reason", reason,
                                 "--watch-parent"], cwd=ROOT, stdin=subprocess.PIPE)

    def _loop(self) -> None:
        reason = "startup"
        while not self._stopping:
            self.proc = self._spawn(reason)
            code = self.proc.wait()
            if self._stopping:
                break
            if self._restart:
                reason, between = self._restart
                self._restart = None
                try:
                    if between:
                        between()
                finally:
                    self._between_done.set()
                continue
            print(f"[lock] stopped unexpectedly (exit code {code}); restarting", flush=True)
            reason = "crash"
            time.sleep(2)
            if self._stopping:
                break

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True).start()

    def restart(self, reason: str, between=None) -> None:
        """Stop the lock, run `between()` while it is off, then start it again."""
        self._between_done.clear()
        self._restart = (reason, between)
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
        self._between_done.wait(10)

    def stop(self) -> None:
        self._stopping = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Start the door system (Laptop A).")
    parser.add_argument("--broker", choices=["auto", "mosquitto", "builtin"], default="auto",
                        help="which MQTT broker to start (default: Mosquitto if installed)")
    parser.add_argument("--port", type=int, help="dashboard port (default from settings)")
    args = parser.parse_args(argv)
    settings = load_settings()
    dash_port = args.port or settings["door_dashboard_port"]

    if ensure_keys():
        print("[setup] created new keys in keys/")

    broker = start_broker(args.broker, settings["broker_port"], settings)
    supervisor = LockSupervisor()
    supervisor.start()

    import uvicorn
    from door_system.dashboard import server
    server.SUPERVISOR = supervisor

    addresses = lan_addresses()
    print("\n" + "=" * 64)
    print(" LAB DOOR SYSTEM is running")
    print(f"   Dashboard:   http://localhost:{dash_port}")
    print(f"   MQTT broker: port {settings['broker_port']}")
    if addresses:
        print(f"   Attacker laptop should use:  --broker {addresses[0]}")
    print(" Press Ctrl+C to stop.")
    print("=" * 64 + "\n", flush=True)
    try:
        uvicorn.run(server.app, host="0.0.0.0", port=dash_port, log_level="warning")
    finally:
        supervisor.stop()
        if broker:
            broker.terminate()


if __name__ == "__main__":
    main()
