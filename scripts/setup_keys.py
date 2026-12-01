"""Create the keys shared by the owner's app and the door lock (the "pairing" step).

    python scripts/setup_keys.py           # create keys if missing
    python scripts/setup_keys.py --force   # create new keys

Files in keys/:
  owner_app_private.pem / owner_app_public.pem   ECDSA key the app signs challenge answers with
  psk.bin                                        shared key for the tamper seal and encryption
The attacker laptop never needs this folder.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.config import KEYS_DIR  # noqa: E402
from common.crypto_utils import generate_private_key, save_private_key, save_public_key  # noqa: E402

FILES = ["owner_app_private.pem", "owner_app_public.pem", "psk.bin"]


def ensure_keys(force: bool = False) -> bool:
    """Create keys if any are missing. Returns True if new keys were made."""
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    if not force and all((KEYS_DIR / f).exists() for f in FILES):
        return False
    key = generate_private_key()
    save_private_key(key, KEYS_DIR / "owner_app_private.pem")
    save_public_key(key.public_key(), KEYS_DIR / "owner_app_public.pem")
    (KEYS_DIR / "psk.bin").write_bytes(os.urandom(32))
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--force", action="store_true", help="replace existing keys")
    made = ensure_keys(parser.parse_args().force)
    print(f"Keys {'created' if made else 'already exist'} in {KEYS_DIR}")
