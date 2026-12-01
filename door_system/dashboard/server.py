"""Door dashboard (Laptop A): web page + live WebSocket feed.

Started by run_door.py.  Open http://localhost:8000
"""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Body, FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from common.config import RESULTS_DIR, load_settings
from common.protections import ALL, META, PRESETS, Protections

from ..door_db import DoorDB
from ..monitor import Monitor, TruthRegistry
from ..owner_app import OwnerApp

STATIC = Path(__file__).parent / "static"

# Set by run_door.py so the dashboard can restart the lock on "Reset demo".
SUPERVISOR = None



class Hub:
    """Fans out events from MQTT threads to every open browser tab."""

    def __init__(self):
        self.loop: asyncio.AbstractEventLoop | None = None
        self.clients: set[asyncio.Queue] = set()

    def emit(self, kind: str, data) -> None:
        if self.loop is None:
            return
        message = json.dumps({"type": kind, "data": data}, default=str)
        self.loop.call_soon_threadsafe(self._broadcast, message)

    def _broadcast(self, message: str) -> None:
        for q in list(self.clients):
            if q.qsize() < 500:
                q.put_nowait(message)


hub = Hub()
settings = load_settings()
db = DoorDB()
truth = TruthRegistry()
owner: OwnerApp | None = None
monitor: Monitor | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global owner, monitor
    hub.loop = asyncio.get_running_loop()
    monitor =Monitor(settings, db, truth, hub.emit)
    owner = OwnerApp(settings, db, truth, hub.emit)
    monitor.start()
    owner.start()
    yield
    owner.stop()
    monitor.stop()


app = FastAPI(title="Lab Door System", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def snapshot() -> dict:
    return {
        "protections": db.get_protections().to_dict(),
        "meta": META,
        "presets": PRESETS,
        "lock_state": monitor.lock_state if monitor else "UNKNOWN",
        "attacker_online": monitor.attacker_online if monitor else False,
        "broker_connected": monitor.bus.connected if monitor else False,
        "scoreboard": db.scoreboard(),
        "alerts": db.recent_alerts(30),
        "last_boot": monitor.last_boot if monitor else None,
        "settings": {k: settings[k] for k in ("auto_relock_seconds", "broker_port")},
    }


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/state")
def get_state():
    return snapshot()


@app.post("/api/protections")
def set_protections(body: dict = Body(...)):
    if "flags" in body:                       # full list of switched-on protections
        prot = Protections.of(*[f for f in body["flags"] if f in ALL])
    else:                                     # change a single switch
        prot = db.get_protections()
        for key, value in body.get("set", {}).items():
            if key in ALL:
                setattr(prot, key, bool(value))
    db.set_protections(prot)
    hub.emit("protections", prot.to_dict())
    return prot.to_dict()


@app.post("/api/owner/command")
def owner_command(body: dict = Body(...)):
    cmd = str(body.get("cmd", "UNLOCK")).upper()
    if cmd != "UNLOCK":
        return JSONResponse({"ok": False, "error": "unknown command"}, status_code=400)
    return owner.send_command(cmd)


@app.post("/api/reset")
def reset_demo():
    def clear():
        db.reset_demo()
        monitor.reset()

    if SUPERVISOR is not None:
        SUPERVISOR.restart("reset", between=clear)     # lock is stopped while memory is cleared
    else:
        clear()
    hub.emit("reset", {})
    hub.emit("scoreboard", db.scoreboard())
    return {"ok": True}


@app.get("/api/results")
def results():
    summary = RESULTS_DIR / "summary.json"
    if not summary.exists():
        return JSONResponse({"available": False})
    return {"available": True, **json.loads(summary.read_text())}


@app.get("/results/{name}")
def result_file(name: str):
    path = (RESULTS_DIR / name).resolve()
    if path.parent != RESULTS_DIR.resolve() or not path.exists():
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(path)


@app.websocket("/ws")
async def websocket(ws: WebSocket):
    await ws.accept()
    queue: asyncio.Queue = asyncio.Queue()
    hub.clients.add(queue)
    try:
        await ws.send_text(json.dumps({"type": "hello", "data": snapshot()}, default=str))
        while True:
            await ws.send_text(await queue.get())
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        hub.clients.discard(queue)
