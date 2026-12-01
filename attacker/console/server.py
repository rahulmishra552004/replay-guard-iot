"""Attacker console (Laptop B): web page + live feed.  Started by run_attacker.py."""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Body, FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from ..attacker import Attacker

STATIC = Path(__file__).parent / "static"
CONFIG = {"broker_host": "127.0.0.1", "broker_port": 1883}   # set by run_attacker.py


class Hub:
    def __init__(self):
        self.loop = None
        self.clients: set[asyncio.Queue] = set()

    def emit(self, kind, data):
        if self.loop is None:
            return
        message = json.dumps({"type": kind, "data": data}, default=str)
        self.loop.call_soon_threadsafe(lambda: [q.put_nowait(message) for q in list(self.clients)])


hub = Hub()
attacker: Attacker | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global attacker
    hub.loop = asyncio.get_running_loop()
    attacker = Attacker(CONFIG["broker_host"], CONFIG["broker_port"], hub.emit)
    attacker.start()
    yield
    attacker.stop()


app = FastAPI(title="Attacker Console", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def snapshot() -> dict:
    return {"broker": f"{CONFIG['broker_host']}:{CONFIG['broker_port']}", "connected": attacker.bus.connected,
            "captures": attacker.captures(), "attacks": attacker.attacks(),
            "door": attacker.door_state}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/state")
def state():
    return snapshot()


@app.post("/api/replay")
def replay(body: dict = Body(...)):
    return attacker.replay(int(body["id"]))


@app.post("/api/tamper")
def tamper(body: dict = Body(...)):
    return attacker.tamper(int(body["id"]))


@app.post("/api/forge")
def forge():
    return attacker.forge()


@app.post("/api/clear")
def clear():
    attacker.clear()
    hub.emit("cleared", {})
    return {"ok": True}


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
