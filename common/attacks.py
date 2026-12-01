"""Message manipulation used by the attacker (and by the evaluation script)."""
from __future__ import annotations

import json
import os

from .crypto_utils import b64d, b64e, canonical


def tamper_payload(payload: bytes) -> tuple[bytes, str]:
    """Change a captured message so it looks like a new, never-used command.

    Returns (modified message, plain description of what was changed).
    """
    try:
        msg = json.loads(payload)
        if not isinstance(msg, dict):
            raise ValueError
    except Exception:
        return payload[:-1] + b"?", "changed the last character"

    if "ct" in msg:                                   # encrypted: we can only flip bits blindly
        try:
            data = bytearray(b64d(msg["ct"]))
            data[0] ^= 0x01
            msg["ct"] = b64e(bytes(data))
        except Exception:
            msg["ct"] = "AAAA" + str(msg["ct"])[4:]
        return canonical(msg), "flipped one bit of the scrambled (encrypted) data"

    changes = []
    if isinstance(msg.get("seq"), int):
        msg["seq"] += 100
        changes.append(f"raised the message number to #{msg['seq']}")
    if "nonce" in msg:
        msg["nonce"] = os.urandom(8).hex()
        changes.append("replaced the one-time code")
    if not changes:
        changes.append("nothing needed changing (the message has no protection fields)")
    return canonical(msg), "; ".join(changes)


def forge_payload() -> bytes:
    """A completely made-up unlock command, as if sent by the owner's app."""
    return canonical({"dev": "owner-app", "cmd": "UNLOCK"})
