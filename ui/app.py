#!/usr/bin/env python3
"""Flask + Socket.IO live dashboard for the DNS sinkhole.

The sinkhole is asyncio; the dashboard is Flask. We run the sinkhole in a
dedicated background thread with its own event loop and funnel the resolver's
``query`` / ``alert`` events into a thread-safe queue. One Socket.IO background
task drains the queue and pushes events plus periodic stats to the browser, the
single-emitter pattern from project004/005 so we never emit from another thread.

Run:  python ui/app.py        then open http://127.0.0.1:5000
"""

from __future__ import annotations

import asyncio
import os
import queue
import sys
import threading

# Allow running this file directly: make the project root importable.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, render_template

from flask_socketio import SocketIO

from core.config import SinkholeConfig
from dns_sinkhole import Sinkhole

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-sinkhole")
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

# Thread-safe bridge from the asyncio sinkhole thread to the Socket.IO emitter.
_bridge: "queue.Queue[tuple[str, dict]]" = queue.Queue(maxsize=10000)


class SinkholeRunner:
    """Owns the sinkhole, its event loop, and the thread they run on."""

    def __init__(self, config: SinkholeConfig) -> None:
        self.config = config
        self.sinkhole: Sinkhole | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.thread: threading.Thread | None = None

    def _on_event(self, kind: str, payload: dict) -> None:
        try:
            _bridge.put_nowait((kind, payload))
        except queue.Full:
            pass

    def _run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.sinkhole = Sinkhole(self.config)
        self.sinkhole.resolver.subscribe(self._on_event)
        try:
            self.loop.run_until_complete(self.sinkhole.serve_forever())
        except asyncio.CancelledError:
            pass

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, name="sinkhole", daemon=True)
        self.thread.start()

    @property
    def store(self):
        return self.sinkhole.store if self.sinkhole else None


def _config_from_env() -> SinkholeConfig:
    """Dashboard sinkhole config, overridable via SINK_HOST / SINK_PORT."""
    config = SinkholeConfig()
    config.host = os.environ.get("SINK_HOST", config.host)
    config.port = int(os.environ.get("SINK_PORT", config.port))
    return config


_runner = SinkholeRunner(_config_from_env())


def _emitter() -> None:
    """Single Socket.IO background task: drain the bridge and push stats."""
    ticks = 0
    while True:
        drained = 0
        while drained < 200:
            try:
                kind, payload = _bridge.get(timeout=0.5)
            except queue.Empty:
                break
            socketio.emit(kind, payload)
            drained += 1
        ticks += 1
        # Push a fresh stats snapshot roughly once a second.
        if _runner.store is not None:
            socketio.emit("stats", _runner.store.stats())
        socketio.sleep(0.5)


@app.route("/")
def index():
    return render_template("index.html", config=_runner.config)


@app.route("/api/stats")
def api_stats():
    if _runner.store is None:
        return jsonify({"error": "sinkhole not started"}), 503
    return jsonify(_runner.store.stats())


@socketio.on("connect")
def on_connect():
    if _runner.store is not None:
        socketio.emit("stats", _runner.store.stats())


def main() -> None:
    _runner.start()
    socketio.start_background_task(_emitter)
    host = os.environ.get("DASH_HOST", "127.0.0.1")
    port = int(os.environ.get("DASH_PORT", "5000"))
    print(f"Dashboard on http://{host}:{port}  (sinkhole on "
          f"{_runner.config.host}:{_runner.config.port})")
    socketio.run(app, host=host, port=port, allow_unsafe_werkzeug=True)


if __name__ == "__main__":
    main()
