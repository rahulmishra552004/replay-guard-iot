"""Laptop B: start the attacker console.

    python run_attacker.py --broker 192.168.1.10      (IP address of Laptop A)

Then open http://localhost:8001
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from common.config import load_settings  # noqa: E402


def main(argv=None) -> None:
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Start the attacker console (Laptop B).")
    parser.add_argument("--broker", default=settings["broker_host"], help="IP address of the door laptop")
    parser.add_argument("--broker-port", type=int, default=settings["broker_port"])
    parser.add_argument("--port", type=int, default=settings["attacker_console_port"], help="console port")
    args = parser.parse_args(argv)

    import uvicorn
    from attacker.console import server
    server.CONFIG.update(broker_host=args.broker, broker_port=args.broker_port)

    print("\n" + "=" * 64)
    print(" ATTACKER CONSOLE is running")
    print(f"   Console:        http://localhost:{args.port}")
    print(f"   Message server: {args.broker}:{args.broker_port}")
    print(" Press Ctrl+C to stop.")
    print("=" * 64 + "\n", flush=True)
    uvicorn.run(server.app, host="0.0.0.0", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
