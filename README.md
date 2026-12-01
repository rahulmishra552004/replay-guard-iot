# Replay Attack Demonstration & Prevention for IoT Access Control

A smart lab door that is opened by MQTT messages. The project shows the door
being fooled by **replay attacks**, then fixes it one layer at a time, and
measures what each protection costs. Everything is simulated in
software and shown live on screen.

**Stack:** Python · MQTT (Mosquitto) · FastAPI · HTML/JavaScript · HMAC-SHA256 · AES-128-GCM · ECDSA · SQLite

---

## 1. Setup (once, on each laptop)

Requires Python 3.10 or newer.

```bash
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux / WSL:  source .venv/bin/activate
pip install -r requirements.txt
```

**MQTT broker:** install [Mosquitto](https://mosquitto.org/download/) on Laptop A
(on Windows, put its full path in `config/settings.json` → `"mosquitto_path"`).
If Mosquitto is not installed, `run_door.py` automatically starts the small
built-in broker in `common/broker.py`, so the demo still works.

Keys are created automatically the first time the door system starts
(`scripts/setup_keys.py`). The attacker laptop never needs them.

---

## 2. Running the demo

### Two laptops (recommended)

Connect both laptops to the **same private network**, such as a phone hotspot or a small
router. Do not use the college Wi-Fi: it usually blocks laptop-to-laptop
traffic, and running attack tools there may break IT rules.

| Laptop A: door system | Laptop B: attacker |
|---|---|
| `python run_door.py` | `python run_attacker.py --broker <IP of Laptop A>` |
| Open http://localhost:8000 | Open http://localhost:8001 |

`run_door.py` prints the address Laptop B should use.

**Windows firewall on Laptop A:** allow the MQTT port (run as administrator):
```
netsh advfirewall firewall add rule name="MQTT demo" dir=in action=allow protocol=TCP localport=1883
```

**If Laptop A runs the project inside WSL:** WSL is hidden from the network by
default. Turn on mirrored networking by creating `C:\Users\<you>\.wslconfig` with
```
[wsl2]
networkingMode=mirrored
```
then run `wsl --shutdown` and start again. Alternatively, run the project with
Python directly on Windows.

### One laptop (backup if the network fails)

```bash
python run_solo.py
```
Door dashboard at http://localhost:8000, attacker console at http://localhost:8001.

If port 8000 is already used by another program: `python run_door.py --port 8010`
(or `python run_solo.py --port 8010`).

---

## 3. Presenting it

1. Switch protections on or off in **Door's protections** (or use a preset), press
   **Unlock** in the Owner's App, then try an attack from the attacker laptop.
   The dashboard shows five protections: tamper seal, message numbers, one-time
   codes, one-time challenge and encryption. The attacker console can replay a
   recorded message, tamper with it and re-send it, or send a fake UNLOCK.
2. **Activity & alarms** lists every decision the lock made and every alarm raised.
   A red badge on the tab counts new alarms.
3. **Reset demo** clears logs, the scoreboard and the lock's memory.
4. **Results** shows the automated evaluation (see section 5).

---

## 4. How it works

```
 LAPTOP A                                              LAPTOP B
 ┌───────────────────────────────────────────┐        ┌──────────────────────┐
 │ Owner's App ─┐                             │        │ Attacker service     │
 │ Door Lock ───┼── MQTT ── Broker :1883 ◄────┼────────┤ (no keys)            │
 │ Monitor ─────┘                             │  Wi-Fi │ Attacker console     │
 │ Dashboard :8000 ◄─ WebSocket ─ browser     │        │ :8001                │
 │ door.db (SQLite)                           │        │ attacker.db (SQLite) │
 └───────────────────────────────────────────┘        └──────────────────────┘
```

* `lab/door1/...` MQTT topics are the real IoT system. `sim/...` topics only
  tell the dashboard who really sent a message (for colours and the scoreboard)
  and whether the attacker is connected. The lock never uses them to decide
  anything.
* The **door lock runs as its own process**. If it stops, everything in its
  memory is lost; `run_door.py` restarts it. **Reset demo** restarts it on purpose.
* **Lock check order** (the first failure stops processing):
  readable format → tamper seal (HMAC / AES-GCM tag) → message number
  (32-message sliding window) → one-time code (nonce cache) → challenge + ECDSA
  signature. The lists of used numbers and codes are updated only after every
  check passes.
* **Keys:** the app and the lock share one fixed key (`keys/psk.bin`), turned into
  an AES-128 key and an HMAC key with HKDF-SHA256. The app also has an ECDSA key
  pair; it signs its answer to the one-time challenge and the lock checks the
  signature with the public half.

### Folder structure

```
common/            shared security layer
  crypto_utils.py    HMAC, AES-GCM, ECDSA, HKDF
  freshness.py       sliding window, nonce cache
  messages.py        CommandBuilder (app) and CommandVerifier (lock pipeline)
  protections.py     the switchable protections
  attacks.py         tamper / forge logic
  mqtt_bus.py, db.py, broker.py, config.py
door_system/       Laptop A
  lock.py            the door lock process
  owner_app.py       the owner's app
  monitor.py         alarms, scoreboard, animation feed
  door_db.py         door.db schema and queries
  captions.py        plain-English text for the Activity list
  dashboard/         FastAPI server + web page
attacker/          Laptop B: attacker service + console
evaluation/        automated tests and charts
scripts/           key setup
run_door.py  run_attacker.py  run_solo.py
```

---

## 5. Evaluation

```bash
python -m evaluation.run_tests
```

This runs every attack against every protection level using the same code as the
demo (with a simulated clock, so it takes seconds and is repeatable). Results go to
`evaluation/results/`: CSV files, `summary.json` (shown in the dashboard's
**Results** tab), and charts for the report (`attack_matrix.png`,
`latency_by_profile.png`, `size_by_profile.png`).

It measures:
* which attack each protection level blocks
* time and size added per message, and the cost of each cryptographic operation

Findings worth discussing in the report:
* **Encryption alone does not stop replay.** An encrypted copy is still a valid
  encrypted message (switch on only Encryption in the live demo and replay).
* **Message numbers and one-time codes need the tamper seal.** Without it (row N1),
  the attacker gives a recorded message a new number and code, and the lock
  accepts it.
* **The one-time challenge is the most expensive layer**: the ECDSA signature
  makes each message about 0.15 ms slower and much larger, and every unlock needs
  an extra round trip to fetch the question.
* **A lock restart reopens the replay gap, except with the challenge.** The used
  message numbers and one-time codes are kept in memory only, so a restarted lock
  accepts a message recorded before the restart (seal + numbers + codes, with or
  without encryption). With the one-time challenge on, it is rejected
  (`BAD_CHALLENGE`), because the restarted lock has no open questions. To show it
  live: send an unlock, press **Reset demo** (which restarts the lock), then replay.
  This case is not yet part of `evaluation/run_tests.py`.

---

## 6. Inspecting the databases

Open `door_system/storage/door.db` in **DB Browser for SQLite** to show:
`events` (every decision with its reason), `boot_log` (every time the lock
started) and `alerts`.
Laptop B's `attacker/storage/attacker.db` holds every captured message and attack.

To capture the real packets, open Wireshark on Laptop A and filter on `tcp.port == 1883`.

---

## 7. Future work: the lock on real hardware

The lock talks to everything else only over MQTT, so it can move onto a board
while the owner's app, dashboard and attacker stay on the laptops.

* **Raspberry Pi (simplest):** `door_system/lock.py` runs almost unchanged. In
  `set_state()`, drive a GPIO pin → relay → 12 V solenoid lock (plus LEDs or a
  buzzer for accepted / rejected commands). Copy `keys/psk.bin` and
  `keys/owner_app_public.pem` to the Pi; the private key stays on the laptop.
* **ESP32 (more realistic, more work):** rewrite the verifier in C++ with mbedTLS
  (HMAC-SHA256, AES-128-GCM, HKDF, ECDSA P-256 verify). The canonical JSON (sorted
  keys, no spaces) must match Python byte for byte. Measuring ECDSA verify time on
  the board would show the real cost of the challenge on a constrained device.

Both need one change first: today the lock reads its protection switches from,
and writes its decisions to, the shared `door.db`. On separate hardware the
dashboard would publish the switches on a retained MQTT topic and the lock would
only publish its events (it already does, on `lab/door1/events`).
