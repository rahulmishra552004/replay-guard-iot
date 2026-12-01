"""Building command messages (owner app) and checking them (door lock).

The live demo and the evaluation script both use these two classes, so the
measured results describe exactly the code that runs in the demo.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Callable

from .crypto_utils import (SharedKeys, aes_decrypt, aes_encrypt, canonical, ecdsa_sign,
                           ecdsa_verify, hmac_check, hmac_tag)
from .freshness import NonceCache, SlidingWindow
from .protections import Protections

VALID_COMMANDS = ("UNLOCK",)

# The order in which the lock runs its checks (first failure stops processing).
CHECK_ORDER = ["format", "seal", "seq", "nonce", "challenge"]


def encryption_aad(dev: str) -> bytes:
    """Data that AES-GCM authenticates but does not encrypt (the sender)."""
    return canonical({"dev": dev})


# =========================================================================
# Sender side (owner's app)
# =========================================================================
class CommandBuilder:
    def __init__(self, dev: str, signing_key, next_seq: Callable[[], int]):
        self.dev = dev
        self.signing_key = signing_key
        self.next_seq = next_seq

    def build(self, cmd: str, prot: Protections, keys: SharedKeys,
              chal: str | None = None) -> tuple[bytes, dict]:
        """Return (bytes sent on the network, readable inner message)."""
        inner: dict = {"dev": self.dev, "cmd": cmd}
        if prot.seq:
            inner["seq"] = self.next_seq()                 # message number
        if prot.nonce:
            inner["nonce"] = os.urandom(8).hex()           # one-time random code
        if prot.challenge:
            if not chal:
                raise ValueError("a challenge from the lock is required")
            inner["chal"] = chal                           # the lock's question
            inner["sig"] = ecdsa_sign(self.signing_key, canonical(inner))

        if prot.encryption:
            iv, ct = aes_encrypt(keys.k_enc, canonical(inner), encryption_aad(self.dev))
            outer = {"dev": self.dev, "iv": iv, "ct": ct}
        else:
            outer = dict(inner)
            if prot.seal:
                outer["mac"] = hmac_tag(keys.k_mac, canonical(outer))
        return canonical(outer), inner


# =========================================================================
# Receiver side (door lock)
# =========================================================================
@dataclass
class VerifyResult:
    accepted: bool
    reason: str | None          # e.g. "REPLAY_SEQ"; None when accepted
    checks: dict                # check name -> pass / fail / off / skipped
    inner: dict | None = None   # the message as the lock understood it
    detail: str = ""            # one technical sentence
    info: dict = field(default_factory=dict)   # numbers used in captions


class CommandVerifier:
    def __init__(self, owner_public_key, window_size: int = 32, challenge_seconds: float = 10,
                 clock: Callable[[], float] = time.time):
        self.owner_public_key = owner_public_key
        self.challenge_seconds = challenge_seconds
        self.clock = clock
        self.window = SlidingWindow(window_size)        # kept in memory only
        self.nonces = NonceCache()
        self.challenges: dict[str, float] = {}   # open questions -> expiry time (RAM only)

    # ---------------------------------------------------------- challenge
    def issue_challenge(self) -> tuple[str, float]:
        now = self.clock()
        self.challenges = {c: e for c, e in self.challenges.items() if e > now}
        while len(self.challenges) >= 5:                       # keep at most 5 open
            self.challenges.pop(next(iter(self.challenges)))
        chal = os.urandom(8).hex()
        self.challenges[chal] = now + self.challenge_seconds
        return chal, self.challenge_seconds

    # ---------------------------------------------------------- pipeline
    def verify(self, raw: bytes, prot: Protections, keys: SharedKeys) -> VerifyResult:
        now = self.clock()
        enabled = {"format": True, "seal": prot.seal or prot.encryption, "seq": prot.seq,
                   "nonce": prot.nonce, "challenge": prot.challenge}
        checks = {k: ("skipped" if enabled[k] else "off") for k in CHECK_ORDER}
        info: dict = {}
        inner: dict | None = None

        def fail(step: str, reason: str, detail: str) -> VerifyResult:
            checks[step] = "fail"
            return VerifyResult(False, reason, checks, inner, detail, info)

        # 1. Readable format
        try:
            msg = json.loads(raw)
            if not isinstance(msg, dict) or not isinstance(msg.get("dev"), str):
                raise ValueError
        except Exception:
            return fail("format", "MALFORMED", "Not a JSON object with a device name.")
        checks["format"] = "pass"

        # 2. Tamper seal (AES-GCM tag, or HMAC)
        if prot.encryption:
            if "ct" not in msg or "iv" not in msg:
                return fail("seal", "TAMPERED", "Encryption is required but the message is not encrypted.")
            try:
                plain = aes_decrypt(keys.k_enc, msg["iv"], msg["ct"], encryption_aad(msg["dev"]))
                inner = json.loads(plain)
                if not isinstance(inner, dict) or inner.get("dev") != msg["dev"]:
                    raise ValueError
            except Exception:
                inner = None
                return fail("seal", "TAMPERED",
                            "AES-GCM authentication failed (wrong key or modified bytes).")
            checks["seal"] = "pass"
        elif prot.seal:
            body = {k: v for k, v in msg.items() if k != "mac"}
            mac = msg.get("mac")
            inner = body
            if not isinstance(mac, str) or not hmac_check(keys.k_mac, canonical(body), mac):
                return fail("seal", "TAMPERED", "HMAC-SHA256 seal is missing or does not match the contents.")
            checks["seal"] = "pass"
        else:
            inner = {k: v for k, v in msg.items() if k != "mac"}

        info["cmd"] = inner.get("cmd")
        if inner.get("cmd") not in VALID_COMMANDS:
            return fail("format", "BAD_COMMAND", f"Unknown command {inner.get('cmd')!r}.")

        # 3. Message number
        if prot.seq:
            seq = inner.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool):
                return fail("seq", "REPLAY_SEQ", "The message has no message number.")
            info["seq"] = seq
            ok, why = self.window.check(seq)
            if not ok:
                info["seq_why"] = why
                return fail("seq", "REPLAY_SEQ", f"Message number {why}.")
            checks["seq"] = "pass"

        # 4. One-time code
        if prot.nonce:
            nonce = inner.get("nonce")
            if not isinstance(nonce, str) or not nonce:
                return fail("nonce", "REPLAY_NONCE", "The message has no one-time code.")
            info["nonce"] = nonce
            if self.nonces.seen(nonce):
                return fail("nonce", "REPLAY_NONCE", f"One-time code {nonce} was already used.")
            checks["nonce"] = "pass"

        # 5. One-time challenge + ECDSA signature
        if prot.challenge:
            chal, sig = inner.get("chal"), inner.get("sig")
            expires = self.challenges.get(chal) if isinstance(chal, str) else None
            info["chal"] = chal
            if expires is None or expires < now:
                return fail("challenge", "BAD_CHALLENGE",
                            "The message does not answer a question the lock has currently asked.")
            body = {k: v for k, v in inner.items() if k != "sig"}
            if not isinstance(sig, str) or not ecdsa_verify(self.owner_public_key, sig, canonical(body)):
                return fail("challenge", "BAD_CHALLENGE", "The ECDSA signature is not valid.")
            checks["challenge"] = "pass"

        # All active checks passed: only now remember this message.
        if prot.seq:
            self.window.update(inner["seq"])
        if prot.nonce:
            self.nonces.add(inner["nonce"])
        if prot.challenge:
            self.challenges.pop(inner["chal"], None)            # each question works once
        return VerifyResult(True, None, checks, inner, "All active checks passed.", info)
