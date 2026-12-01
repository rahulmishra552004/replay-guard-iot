"""Freshness checks: is this message new, or a copy of an old one?"""
from __future__ import annotations


class SlidingWindow:
    """Remembers which message numbers were already accepted.

    Same idea as the IPsec anti-replay window (RFC 4303, section 3.4.3):
    keep the highest number seen plus a bitmap of the last `size` numbers,
    so messages that arrive slightly out of order are still accepted,
    but every number is accepted only once.
    Bit 0 of the bitmap = `highest`, bit 1 = `highest - 1`, and so on.
    """

    def __init__(self, size: int = 32, highest: int = 0, bitmap: int = 0):
        self.size = size
        self.highest = highest
        self.bitmap = bitmap

    def check(self, seq: int) -> tuple[bool, str]:
        if seq <= 0:
            return False, f"#{seq} is not a valid message number"
        if seq > self.highest:
            return True, ""
        diff = self.highest - seq
        if diff >= self.size:
            return False, (f"#{seq} is too old (only #{self.highest - self.size + 1} "
                           f"to #{self.highest} are remembered)")
        if (self.bitmap >> diff) & 1:
            return False, f"#{seq} was already used"
        return True, ""

    def update(self, seq: int) -> None:
        """Call only after the whole message has been accepted."""
        mask = (1 << self.size) - 1
        if seq > self.highest:
            shift = seq - self.highest
            self.bitmap = ((self.bitmap << shift) | 1) & mask if shift < self.size else 1
            self.highest = seq
        else:
            self.bitmap |= 1 << (self.highest - seq)


class NonceCache:
    """Remembers one-time codes (nonces) that were already used.

    The lock keeps them in memory only, so they are forgotten when it restarts.
    """

    def __init__(self):
        self.entries: set[str] = set()

    def seen(self, nonce: str) -> bool:
        return nonce in self.entries

    def add(self, nonce: str) -> None:
        self.entries.add(nonce)

    def __len__(self) -> int:
        return len(self.entries)
