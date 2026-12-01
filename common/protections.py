"""The protections that can be switched on and off in the demo."""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields


@dataclass
class Protections:
    seal: bool = False          # HMAC-SHA256 tamper seal
    seq: bool = False           # message numbers (sliding window)
    nonce: bool = False         # one-time codes (nonce cache)
    challenge: bool = False     # ECDSA-signed challenge-response
    encryption: bool = False    # AES-128-GCM

    @classmethod
    def from_dict(cls, data: dict | None) -> "Protections":
        data = data or {}
        return cls(**{f.name: bool(data.get(f.name, False)) for f in fields(cls)})

    @classmethod
    def of(cls, *names: str) -> "Protections":
        return cls.from_dict({n: True for n in names})

    def to_dict(self) -> dict:
        return asdict(self)

    def active(self) -> list[str]:
        return [k for k, v in self.to_dict().items() if v]


ALL = [f.name for f in fields(Protections)]

# Shown on the dashboard, in this order: label and plain explanation.
META = [
    {"key": "seal", "label": "Tamper seal",
     "plain": "Detects if anyone changed the message."},
    {"key": "seq", "label": "Message numbers",
     "plain": "Every message number can be used only once."},
    {"key": "nonce", "label": "One-time codes",
     "plain": "The random code inside each message can be used only once."},
    {"key": "challenge", "label": "One-time challenge",
     "plain": "The lock asks a new random question before every command."},
    {"key": "encryption", "label": "Encryption",
     "plain": "Messages are scrambled so the attacker cannot read them."},
]

PRESETS = [
    {"key": "none", "label": "No protection", "flags": []},
    {"key": "seal", "label": "Seal only", "flags": ["seal"]},
    {"key": "freshness", "label": "Seal + freshness", "flags": ["seal", "seq", "nonce"]},
    {"key": "full", "label": "Full protection", "flags": ALL},
]

# Profiles used by the automated evaluation (each adds one layer).
EVAL_PROFILES = [
    ("P0", "No protection", []),
    ("P1", "Tamper seal", ["seal"]),
    ("P2", "+ Message numbers & one-time codes", ["seal", "seq", "nonce"]),
    ("P3", "+ Encryption", ["seal", "seq", "nonce", "encryption"]),
    ("P4", "Full protection", ALL),
    ("C1", "Seal + one-time challenge only", ["seal", "challenge"]),
    ("N1", "Message numbers & one-time codes, no seal", ["seq", "nonce"]),
]
