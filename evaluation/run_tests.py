"""Automated evaluation: every attack against every protection level.

    python -m evaluation.run_tests

Uses exactly the same security code as the live demo (CommandBuilder and
CommandVerifier), but connects the owner's app and the lock directly with a
simulated clock, so every run is quick and repeatable.  Timings are measured
with the real clock.

Writes to evaluation/results/:
  attack_matrix.csv, performance.csv, crypto_ops.csv,
  summary.json (shown in the dashboard's Results tab) and PNG charts.
"""
from __future__ import annotations

import csv
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.attacks import forge_payload, tamper_payload  # noqa: E402
from common.config import RESULTS_DIR  # noqa: E402
from common.crypto_utils import (aes_decrypt, aes_encrypt, ecdsa_sign, ecdsa_verify,  # noqa: E402
                                 generate_private_key, hmac_check, hmac_tag, psk_keys)
from common.messages import CommandBuilder, CommandVerifier  # noqa: E402
from common.protections import EVAL_PROFILES, Protections  # noqa: E402

OWNER_KEY = generate_private_key()
WINDOW, CHALLENGE_TTL = 32, 10

ATTACKS = [
    ("eavesdrop", "Read message", "Can the attacker read what the message says?"),
    ("replay", "Instant replay", "Re-send a recorded message 1 second later"),
    ("tamper", "Tamper", "Give a recorded message a new message number and one-time code, then re-send it"),
    ("forge", "Fake message", "Send a made-up UNLOCK without any keys"),
]


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class Testbed:
    """One owner app and one lock, connected directly (no network)."""

    def __init__(self, prot: Protections, clock=None):
        self.prot = prot
        self.clock = clock or FakeClock()
        self.keys = psk_keys(os.urandom(32))
        self.seq = 0
        self.builder = CommandBuilder("owner-app", OWNER_KEY, self._next_seq)
        self.verifier = CommandVerifier(OWNER_KEY.public_key(), WINDOW, CHALLENGE_TTL, clock=self.clock)

    def _next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def send(self) -> bytes:
        chal = self.verifier.issue_challenge()[0] if self.prot.challenge else None
        wire, _ = self.builder.build("UNLOCK", self.prot, self.keys, chal)
        return wire

    def deliver(self, wire: bytes):
        return self.verifier.verify(wire, self.prot, self.keys)


def outcome(result) -> dict:
    return {"result": "SUCCEEDED" if result.accepted else "BLOCKED", "reason": result.reason}


# ---------------------------------------------------------------- attacks
def run_attack(prot: Protections, attack: str) -> dict:
    tb = Testbed(prot)
    if attack == "forge":
        return outcome(tb.deliver(forge_payload()))
    wire = tb.send()
    assert tb.deliver(wire).accepted, "the owner's own message must be accepted"
    if attack == "eavesdrop":
        msg = json.loads(wire)
        return {"result": "SUCCEEDED" if "cmd" in msg else "BLOCKED", "reason": None if "cmd" in msg else "ENCRYPTED"}
    if attack == "replay":
        tb.clock.advance(1)
        return outcome(tb.deliver(wire))
    if attack == "tamper":
        tb.clock.advance(1)
        changed, _ = tamper_payload(wire)
        return outcome(tb.deliver(changed))
    raise ValueError(attack)


# ---------------------------------------------------------------- performance
def performance(prot: Protections, iterations: int) -> dict:
    tb = Testbed(prot, clock=time.time)
    build = verify = 0.0
    size = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        wire = tb.send()
        t1 = time.perf_counter()
        result = tb.deliver(wire)
        t2 = time.perf_counter()
        assert result.accepted, result.reason
        build += t1 - t0
        verify += t2 - t1
        size = len(wire)
    return {"size_bytes": size, "build_ms": build / iterations * 1000, "verify_ms": verify / iterations * 1000,
            "total_ms": (build + verify) / iterations * 1000}


def timeit(fn, n: int) -> float:
    t0 = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t0) / n * 1000


def crypto_ops() -> list[dict]:
    key16, key32, msg = os.urandom(16), os.urandom(32), os.urandom(96)
    iv, ct = aes_encrypt(key16, msg, b"aad")
    tag = hmac_tag(key32, msg)
    sig = ecdsa_sign(OWNER_KEY, msg)
    pub = OWNER_KEY.public_key()

    return [
        {"op": "HMAC-SHA256 seal", "ms": timeit(lambda: hmac_tag(key32, msg), 5000)},
        {"op": "HMAC-SHA256 check", "ms": timeit(lambda: hmac_check(key32, msg, tag), 5000)},
        {"op": "AES-128-GCM encrypt", "ms": timeit(lambda: aes_encrypt(key16, msg, b"aad"), 5000)},
        {"op": "AES-128-GCM decrypt", "ms": timeit(lambda: aes_decrypt(key16, iv, ct, b"aad"), 5000)},
        {"op": "ECDSA P-256 sign", "ms": timeit(lambda: ecdsa_sign(OWNER_KEY, msg), 500)},
        {"op": "ECDSA P-256 verify", "ms": timeit(lambda: ecdsa_verify(pub, sig, msg), 500)},
    ]


# ---------------------------------------------------------------- charts
def make_charts(perf: list[dict], matrix: dict, profiles: list) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Rectangle

    ink, ink2, grid, blue = "#191919", "#666666", "#e7e7e7", "#257de0"
    plt.rcParams.update({"font.family": "sans-serif", "font.size": 10, "axes.edgecolor": "#c2c2c2",
                         "axes.labelcolor": ink2, "xtick.color": ink2, "ytick.color": ink})
    names = [f"{p['profile']}  {p['name']}" for p in perf][::-1]
    files = []

    for key, title, unit, fmt, fname in [
        ("total_ms", "Time to build and check one message", "milliseconds", "{:.3f} ms", "latency_by_profile.png"),
        ("size_bytes", "Size of one UNLOCK message on the network", "bytes", "{:.0f} B", "size_by_profile.png"),
    ]:
        values = [p[key] for p in perf][::-1]
        fig, ax = plt.subplots(figsize=(9, 4.6))
        bars = ax.barh(names, values, color=blue, height=0.6)
        for bar, v in zip(bars, values):
            ax.text(bar.get_width() + max(values) * 0.01, bar.get_y() + bar.get_height() / 2,
                    fmt.format(v), va="center", fontsize=9, color=ink2)
        ax.set_title(title, loc="left", fontsize=12, color=ink, fontweight="bold")
        ax.set_xlabel(unit)
        ax.set_xlim(0, max(values) * 1.18)
        ax.grid(axis="x", color=grid, linewidth=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.tick_params(axis="y", length=0)
        fig.tight_layout()
        fig.savefig(RESULTS_DIR / fname, dpi=160)
        plt.close(fig)
        files.append(fname)

    # Attack matrix as a figure (status colours always paired with a text label).
    fig, ax = plt.subplots(figsize=(11, 0.55 * len(profiles) + 1.4))
    ax.set_xlim(0, len(ATTACKS))
    ax.set_ylim(0, len(profiles))
    ax.invert_yaxis()
    for r, (pid, pname, _) in enumerate(profiles):
        for c, (akey, _, _) in enumerate(ATTACKS):
            blocked = matrix[pid][akey]["result"] == "BLOCKED"
            ax.add_patch(Rectangle((c + 0.04, r + 0.08), 0.92, 0.84, color="#e8f7eb" if blocked else "#fdecec"))
            ax.text(c + 0.5, r + 0.5, "✓ Blocked" if blocked else "✗ Got in", ha="center", va="center",
                    fontsize=9, color="#006c10" if blocked else "#a51d1e", fontweight="bold")
    ax.set_xticks([i + 0.5 for i in range(len(ATTACKS))], [a[1] for a in ATTACKS], fontsize=9)
    ax.xaxis.tick_top()
    ax.set_yticks([i + 0.5 for i in range(len(profiles))], [f"{p[0]}  {p[1]}" for p in profiles], fontsize=9)
    ax.tick_params(length=0)
    for side in ax.spines.values():
        side.set_visible(False)
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / "attack_matrix.png", dpi=160)
    plt.close(fig)
    files.append("attack_matrix.png")
    return files


# ---------------------------------------------------------------- main
def write_csv(name: str, rows: list[dict]) -> None:
    with open(RESULTS_DIR / name, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main(iterations: int = 300) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print("Running attacks against every protection level ...")
    matrix, matrix_rows = {}, []
    for pid, pname, flags in EVAL_PROFILES:
        prot = Protections.of(*flags)
        matrix[pid] = {a: run_attack(prot, a) for a, _, _ in ATTACKS}
        matrix_rows.append({"profile": pid, "name": pname,
                            **{a: matrix[pid][a]["result"] for a, _, _ in ATTACKS}})
        print(f"  {pid:3} {pname:40} " + " ".join(
            ("ok " if matrix[pid][a]["result"] == "BLOCKED" else "X  ") for a, _, _ in ATTACKS))

    print("Measuring performance ...")
    perf = []
    for pid, pname, flags in EVAL_PROFILES:
        prot = Protections.of(*flags)
        perf.append({"profile": pid, "name": pname, **{k: round(v, 5) for k, v in performance(prot, iterations).items()}})
    ops = crypto_ops()

    write_csv("attack_matrix.csv", matrix_rows)
    write_csv("performance.csv", perf)
    write_csv("crypto_ops.csv", [{"op": o["op"], "ms": round(o["ms"], 5)} for o in ops])
    charts = make_charts(perf, matrix, EVAL_PROFILES)
    summary = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "iterations": iterations,
        "profiles": [{"id": p, "name": n, "flags": f} for p, n, f in EVAL_PROFILES],
        "attacks": [{"key": k, "name": n, "plain": d} for k, n, d in ATTACKS],
        "matrix": matrix, "performance": perf,
        "crypto_ops": ops, "charts": charts,
    }
    (RESULTS_DIR / "summary.json").write_text(json.dumps(summary, indent=2))
    print(f"Done. Results written to {RESULTS_DIR}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 300)
