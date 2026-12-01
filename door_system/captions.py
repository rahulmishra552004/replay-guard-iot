"""Turns the lock's technical decisions into plain English for the Activity list."""
from __future__ import annotations

ATTACK_VERBS = {
    "replay": "re-sent a message it had recorded earlier",
    "tamper": "changed a recorded message and sent it",
    "forge": "sent a fake 'Unlock' message it made up",
}


def reason_text(reason: str | None, ev: dict) -> str:
    info = ev.get("info") or {}
    if reason == "REPLAY_SEQ":
        if "seq" in info:
            why = info.get("seq_why", "")
            if "too old" in why:
                return f"message number #{info['seq']} is too old to be accepted"
            return f"message number #{info['seq']} had already been used"
        return "it carried no message number"
    return {
        "MALFORMED": "the message was not in a valid format",
        "BAD_COMMAND": "it did not contain a valid command",
        "TAMPERED": ("its tamper seal did not match: the message was changed, "
                     "or it was not sealed with the right secret key"),
        "REPLAY_NONCE": "its one-time code had already been used",
        "BAD_CHALLENGE": "it did not correctly answer the lock's current one-time question",
    }.get(reason or "", "a security check failed")


def describe(ev: dict, sender: str, meta: dict | None) -> dict:
    """Return {tone, title, text} describing one decision of the lock."""
    meta = meta or {}
    accepted = ev.get("decision") == "ACCEPTED"
    checks = ev.get("checks") or {}
    active = [k for k, v in checks.items() if v != "off" and k != "format"]

    if sender == "owner":
        if accepted:
            if active:
                tail = f"It passed all {len(active)} active security checks."
            else:
                tail = "No protections are switched on, so the lock accepted it without checking anything."
            return {"tone": "good", "title": "Door opened by the owner",
                    "text": f"The owner sent an 'Unlock' message. {tail}"}
        return {"tone": "warning", "title": "The owner's message was refused",
                "text": f"The lock refused the owner's own message because {reason_text(ev.get('reason'), ev)}."}

    if sender == "attacker":
        attack = meta.get("attack") or "replay"
        verb = ATTACK_VERBS.get(attack, "sent a message")
        if accepted:
            hints = {
                "replay": "The lock could not tell it was a copy, so it obeyed.",
                "tamper": "Nothing in the lock detected the change.",
                "forge": "Without a tamper seal, the lock cannot tell who wrote a message.",
            }
            return {"tone": "critical", "title": "The attacker got in!",
                    "text": f"The attacker {verb}. {hints.get(attack, '')}"}
        return {"tone": "good", "title": "Attack blocked",
                "text": f"The attacker {verb}. The lock rejected it because {reason_text(ev.get('reason'), ev)}."}

    status = "accepted" if accepted else "rejected"
    text = "A message arrived from a sender the demo does not know (for example a manual test tool)."
    if not accepted:
        text += f" It was rejected because {reason_text(ev.get('reason'), ev)}."
    return {"tone": "info", "title": f"Message from an unknown sender {status}", "text": text}
