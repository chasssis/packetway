"""PacketWay backend: serves the frontend and streams packets over a websocket.

    python backend/server.py

Then open the printed http://localhost:8000 URL. Live capture is used when
scapy + root/admin are available; otherwise it falls back to simulated traffic.

Env overrides: PW_HTTP_PORT, PW_WS_PORT, PW_HOST, PW_SIMULATE=1, PW_RATE,
PW_IFACE, ANTHROPIC_API_KEY, PW_MODEL.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import os
import socket
import tempfile
import threading
import time
import urllib.request
from functools import partial
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import parse_qs, urlparse, urlsplit

import pcapreplay

try:  # websockets >= 13: the asyncio implementation moved; legacy top-level
    # serve() is deprecated and slated for removal
    from websockets.asyncio.server import serve as ws_serve
except ImportError:  # pragma: no cover - older websockets
    from websockets import serve as ws_serve

import capture as capture_mod
import simulator as sim_mod
from classifier import Classifier

HERE = os.path.dirname(os.path.abspath(__file__))
FRONTEND = os.path.normpath(os.path.join(HERE, "..", "frontend"))

HTTP_PORT = int(os.environ.get("PW_HTTP_PORT", "8000"))
WS_PORT = int(os.environ.get("PW_WS_PORT", "8765"))
HOST = os.environ.get("PW_HOST", "localhost")
SIM_RATE = float(os.environ.get("PW_RATE", "8"))  # simulated packets/sec
IFACE = os.environ.get("PW_IFACE") or None        # live capture interface

# Packets are coalesced into one websocket frame per tick instead of one frame
# per packet: at live-capture rates (thousands/s) per-packet frames dominate
# both the server's send loop and the browser's message handling.
BATCH_S = 0.016
BATCH_MAX = 500

CLIENTS: set = set()
_ids = itertools.count(1)
# base_mode is the ambient source (live/simulated); mode is what's live right
# now (base, or "pcap" while a capture file is replaying).
STATE = {"mode": "simulated", "base_mode": "simulated", "iface": None}

# One PCAP replay at a time. `active` gates the ambient sources: while a replay
# runs, live/sim stop emitting so the file has the highway to itself. `gen` is a
# generation token: each new replay bumps it, and a replay only keeps running
# while its own generation is current — a plain active flag can't supersede an
# in-flight replay, because the new replay re-arms the flag before the old
# coroutine ever gets a chance to observe it.
PCAP = {"active": False, "paused": False, "speed": 1.0,
        "sent": 0, "total": 0, "name": None, "done": True, "gen": 0}
PCAP_PUBLIC = ("active", "paused", "speed", "sent", "total", "name")

# Set in main() so the (threaded) HTTP handlers can reach the event loop.
RUNTIME: dict = {}


def ambient_gate() -> bool:
    """Live/simulated sources emit only when no PCAP replay is active."""
    return not PCAP["active"]


def _endpoint(ip, port):
    if ip is None:
        return None
    return f"{ip}:{port}" if port else ip


def finalize(base: dict) -> str:
    """Stamp shared fields and serialize one packet to a JSON string."""
    base.setdefault("lost", False)
    base.setdefault("latency_ms", 8.0)
    base["id"] = next(_ids)
    if base.get("ts") is None:
        base["ts"] = round(time.time(), 3)
    base["src"] = _endpoint(base.get("src_ip"), base.get("sport"))
    base["dst"] = _endpoint(base.get("dst_ip"), base.get("dport"))
    base["kind"] = "packet"
    return json.dumps(base)


# ------------------------------------------------------------- origin policy
def _local_hosts() -> set:
    """Names a browser may legitimately use to reach this server."""
    hosts = {"localhost", "127.0.0.1", "::1", HOST}
    try:
        hosts.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return {h.lower() for h in hosts if h}


ALLOWED_HOSTS = _local_hosts()


def origin_allowed(headers) -> bool:
    """Reject cross-site browser requests, for the control endpoints and the
    packet stream alike (in live mode the stream carries real traffic
    metadata, and browsers allow cross-origin WebSocket connections).

    No Origin header (curl, scripts) is fine. A browser Origin must name this
    server, and so must the Host header: checking Origin against Host alone
    is defeated by DNS rebinding, where evil.example resolves to 127.0.0.1 and
    the browser sends *both* headers as evil.example."""
    origin = headers.get("Origin")
    if not origin:
        return True
    o_host = (urlsplit(origin).hostname or "").lower()
    h_host = (urlsplit("//" + (headers.get("Host") or "")).hostname or "").lower()
    return bool(o_host) and o_host in ALLOWED_HOSTS and h_host in ALLOWED_HOSTS


# ---------------------------------------------------------------- AI explain
# claude-3-5-haiku-latest (the old default) was retired in Feb 2026 — requests
# to it 404 and the client silently falls back to the built-in knowledge base.
AI_MODEL = os.environ.get("PW_MODEL", "claude-opus-4-8")
_FIELD_MAX = 300   # alert fields come from the browser; keep the prompt bounded


def _field(v, n=_FIELD_MAX) -> str:
    s = v if isinstance(v, str) else json.dumps(v)
    return s if len(s) <= n else s[:n] + "…"


def _claude_explain(alert: dict, key: str) -> str:
    """Ask the Claude API to explain one alert. Raises on failure (caller falls back)."""
    meta = alert.get("meta") if isinstance(alert.get("meta"), dict) else {}
    prompt = (
        "You are a senior SOC (security operations) analyst. A network "
        "threat-detection system raised this alert:\n"
        f"- title: {_field(alert.get('title'))}\n"
        f"- severity: {_field(alert.get('severity'))}\n"
        f"- kind: {_field(alert.get('kind'))}\n"
        f"- detail: {_field(alert.get('detail'))}\n"
        f"- fields: {_field(meta, 1200)}\n\n"
        "Explain it for an analyst in exactly these four short sections, each on "
        "its own line prefixed by the label and a colon: "
        "What happened:, Why it's flagged:, Risk & associated attacks:, "
        "Recommended action:. Be specific to the fields above, plain text, no "
        "markdown, under 180 words total."
    )
    body = json.dumps({
        "model": AI_MODEL,
        "max_tokens": 600,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=body, method="POST",
        headers={"content-type": "application/json", "x-api-key": key,
                 "anthropic-version": "2023-06-01"})
    with urllib.request.urlopen(req, timeout=20) as r:
        resp = json.loads(r.read())
    parts = resp.get("content") or []
    return "".join(b.get("text", "") for b in parts if b.get("type") == "text").strip()


# ---------------------------------------------------------------- pcap control
async def _run_pcap(path, name):
    """Take over the highway with a PCAP replay, then restore the ambient feed.
    Runs on the event loop; scheduled from the (threaded) upload handler."""
    PCAP["gen"] = gen = PCAP["gen"] + 1   # supersede any in-flight replay
    PCAP.update(active=True, paused=False, speed=1.0, sent=0,
                total=0, name=name, done=False)
    STATE["mode"] = "pcap"
    await broadcast(json.dumps({"kind": "status", "mode": "pcap", "name": name}))
    loop = asyncio.get_running_loop()
    try:
        # count first so the client can show progress — in a worker thread, so a
        # big file doesn't stall the event loop (and the broadcast with it)
        total = await loop.run_in_executor(None, pcapreplay.count_packets, path)
        if PCAP["gen"] == gen:
            PCAP["total"] = total
        await pcapreplay.replay(
            path, RUNTIME["queue"], RUNTIME["classifier"], finalize,
            capture_mod._parse, PCAP, gen)
    except Exception as exc:
        print(f"[packetway] pcap replay failed: {exc}")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
        # a superseded replay only cleans up its own file; the shared state now
        # belongs to the replay that replaced it
        if PCAP["gen"] == gen:
            PCAP["active"] = False
            PCAP["done"] = True
            STATE["mode"] = STATE["base_mode"]
            await broadcast(json.dumps({"kind": "status", "mode": STATE["base_mode"]}))


def _stop_pcap_sync():
    """Signal the current replay to stop (it unwinds on its own next tick)."""
    PCAP["active"] = False


def _pcap_public() -> dict:
    return {k: PCAP[k] for k in PCAP_PUBLIC}


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args, **kwargs):
        pass

    MAX_BODY = 64 * 1024               # /api/explain and /api/pcap/control
    MAX_PCAP = 250 * 1024 * 1024       # 250 MB capture upload ceiling

    def _json(self, code, obj=None):
        self.send_response(code)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        if obj is not None:
            self.wfile.write(json.dumps(obj).encode())

    def _read_body(self, limit):
        n = int(self.headers.get("Content-Length", 0))
        if n < 0 or n > limit:
            raise ValueError("bad content length")
        return self.rfile.read(n) if n else b""

    def _read_json(self, limit) -> dict:
        """Body as a JSON object. Raises ValueError for anything else —
        including a JSON array or string, which `.get()` would blow up on."""
        data = json.loads(self._read_body(limit) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return data

    def _origin_ok(self):
        return origin_allowed(self.headers)

    def do_GET(self):
        if self.path == "/api/state":
            return self._json(200, {
                "mode": STATE["mode"], "base_mode": STATE["base_mode"],
                "iface": STATE["iface"], "ws_port": WS_PORT,
                "pcap": _pcap_public(),
                "replay_available": capture_mod.have_scapy(),
                "interfaces": capture_mod.interfaces(),
            })
        return super().do_GET()

    def do_POST(self):
        if not self._origin_ok():
            return self._json(403, {"error": "cross-origin request refused"})
        if self.path == "/api/explain":
            return self._explain()
        if self.path.startswith("/api/pcap/control"):
            return self._pcap_control()
        if self.path.startswith("/api/pcap"):
            return self._pcap_upload()
        self.send_error(404)

    # ---- /api/explain: Claude write-up (fails soft to the built-in KB) ----
    def _explain(self):
        try:
            alert = self._read_json(self.MAX_BODY).get("alert")
            if not isinstance(alert, dict):
                raise ValueError("alert must be an object")
        except Exception:
            return self._json(400, {"error": "bad request"})
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            return self._json(204)          # no AI configured -> client uses KB
        try:
            text = _claude_explain(alert, key)
            return self._json(200, {"text": text})
        except Exception as exc:            # fail soft -> client uses built-in KB
            print(f"[packetway] AI explain failed: {exc}")
            return self._json(502)

    # ---- /api/pcap: upload a capture file and start replaying it ----
    def _pcap_upload(self):
        loop = RUNTIME.get("loop")
        if loop is None or not capture_mod.have_scapy():
            return self._json(503, {"error": "PCAP replay needs scapy installed on the server"})
        name = (parse_qs(urlparse(self.path).query).get("name", ["capture.pcap"])[0])[:120]
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._json(411, {"error": "content-length required"})
        if n <= 0:
            return self._json(400, {"error": "empty upload"})
        if n > self.MAX_PCAP:
            return self._json(413, {"error": "file too large"})
        # stream to disk in chunks — a capture can be 250 MB, and buffering the
        # whole body in RAM would let concurrent uploads exhaust memory
        fd, path = tempfile.mkstemp(suffix=".pcap", prefix="packetway-")
        try:
            with os.fdopen(fd, "wb") as f:
                remaining = n
                while remaining:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        raise ValueError("truncated upload")
                    f.write(chunk)
                    remaining -= len(chunk)
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            return self._json(400, {"error": "upload failed"})
        loop.call_soon_threadsafe(
            lambda: asyncio.create_task(_run_pcap(path, name)))
        return self._json(200, {"ok": True, "name": name, "bytes": n})

    # ---- /api/pcap/control: pause / resume / speed / stop ----
    def _pcap_control(self):
        loop = RUNTIME.get("loop")
        try:
            data = self._read_json(self.MAX_BODY)
        except Exception:
            return self._json(400, {"error": "bad request"})
        action = data.get("action")
        if action not in ("pause", "resume", "speed", "stop"):
            return self._json(400, {"error": "unknown action"})

        def apply():
            if action == "pause":
                PCAP["paused"] = True
            elif action == "resume":
                PCAP["paused"] = False
            elif action == "speed":
                try:
                    PCAP["speed"] = max(0.1, min(50.0, float(data.get("speed", 1))))
                except (TypeError, ValueError):
                    pass
            elif action == "stop":
                _stop_pcap_sync()

        if loop:
            loop.call_soon_threadsafe(apply)
        return self._json(200, {"ok": True, "pcap": _pcap_public()})

    def end_headers(self):
        # Dev server: never cache, so edits show up on a plain reload.
        self.send_header("Cache-Control", "no-store, max-age=0")
        super().end_headers()


def start_http():
    handler = partial(_QuietHandler, directory=FRONTEND)
    httpd = ThreadingHTTPServer((HOST, HTTP_PORT), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True,
                     name="packetway-http").start()
    return httpd


def _ws_headers(ws):
    req = getattr(ws, "request", None)
    headers = getattr(req, "headers", None)
    if headers is None:  # legacy websockets (<13) fallback
        headers = getattr(ws, "request_headers", {})
    return headers


async def ws_handler(ws):
    if not origin_allowed(_ws_headers(ws)):
        await ws.close(1008, "origin not allowed")
        return
    CLIENTS.add(ws)
    try:
        await ws.send(json.dumps({
            "kind": "hello", "mode": STATE["mode"], "iface": STATE["iface"],
            "pcap_name": PCAP["name"] if PCAP["active"] else None,
        }))
        async for _ in ws:  # we don't expect client messages; just keep open
            pass
    except Exception:
        pass
    finally:
        CLIENTS.discard(ws)


async def _send_safe(ws, msg):
    try:
        await ws.send(msg)
    except Exception:
        CLIENTS.discard(ws)


async def broadcast(msg: str):
    if CLIENTS:
        # concurrent fan-out: one slow client can't stall the others
        await asyncio.gather(*(_send_safe(ws, msg) for ws in list(CLIENTS)))


async def broadcaster(queue: asyncio.Queue):
    """Drain the packet queue into one websocket frame per BATCH_S tick: a
    single packet goes as-is, a burst goes as a JSON array of packets."""
    while True:
        msgs = [await queue.get()]
        await asyncio.sleep(BATCH_S)
        while len(msgs) < BATCH_MAX:
            try:
                msgs.append(queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        await broadcast(msgs[0] if len(msgs) == 1 else "[" + ",".join(msgs) + "]")


async def main():
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue(maxsize=2000)
    classifier = Classifier()
    RUNTIME.update(loop=loop, queue=queue, classifier=classifier)

    def fall_back_to_sim():
        """Live sniffing died after startup: switch to simulated traffic so
        the highway doesn't sit empty, and tell connected clients."""
        if STATE["base_mode"] == "simulated":
            return
        STATE["base_mode"] = "simulated"
        if not PCAP["active"]:
            STATE["mode"] = "simulated"
        print("[packetway] live capture failed -> simulated traffic")
        asyncio.create_task(sim_mod.run(queue, finalize, rate=SIM_RATE, gate=ambient_gate))
        if not PCAP["active"]:
            asyncio.create_task(broadcast(json.dumps({"kind": "status", "mode": "simulated"})))

    can_live, reason = capture_mod.capability()
    if can_live:
        STATE["mode"] = STATE["base_mode"] = "live"
        STATE["iface"] = IFACE
        print(f"[packetway] {reason}" + (f" (iface {IFACE})" if IFACE else ""))
        capture_mod.start(loop, queue, classifier, finalize, iface=IFACE,
                          on_fail=lambda: loop.call_soon_threadsafe(fall_back_to_sim),
                          gate=ambient_gate)
    else:
        STATE["mode"] = STATE["base_mode"] = "simulated"
        print(f"[packetway] {reason} -> simulated traffic")
        asyncio.create_task(sim_mod.run(queue, finalize, rate=SIM_RATE, gate=ambient_gate))

    start_http()
    print(f"[packetway] mode : {STATE['mode']}")
    print(f"[packetway] open : http://{HOST}:{HTTP_PORT}")
    print(f"[packetway] AI   : {'Claude API (key set)' if os.environ.get('ANTHROPIC_API_KEY') else 'built-in knowledge base (set ANTHROPIC_API_KEY for live AI)'}")
    print(f"[packetway] ws   : ws://{HOST}:{WS_PORT}")
    print("[packetway] Ctrl+C to stop")

    async with ws_serve(ws_handler, HOST, WS_PORT, ping_interval=20):
        await broadcaster(queue)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[packetway] bye")
