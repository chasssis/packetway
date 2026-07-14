# PacketWay

Live network traffic, rendered as a night highway and drawn entirely in ascii —
the whole 3D scene passes through a glyph shader, so the wire arrives as a
field of characters on ink. Every packet rolls past as a vehicle whose type
encodes its protocol, whose size maps to packet bytes, speed to TTL, and paint
job to latency. The world is monochrome; the one saturated color (magenta) is
reserved for flagged threats. Built to make the shape of a network's traffic
*legible at a glance* — an attacker's-eye view of the wire, typeset like a
field study.

```
Python (scapy + websockets)  ─►  WebSocket  ─►  Three.js highway
   capture / simulate            packet JSON      vehicles + dash HUD
```

## Run

```bash
cd OceanTraffic
python -m venv venv
venv\Scripts\Activate.ps1          # Windows PowerShell
pip install -r backend/requirements.txt
python backend/server.py
```

Then open **http://localhost:8000**.

The backend serves the frontend *and* the packet stream, so that one command is
all you need. Stop with `Ctrl+C`.

### Live capture vs. simulation

- **Live capture** runs when `scapy` is installed **and** you're root/admin
  **and** an interface is available. On Windows that also needs
  [Npcap](https://npcap.com/). Run the terminal as Administrator.
- Otherwise the server falls back to **realistic simulated traffic** — a
  believable mix of HTTP/DNS/UDP/ARP with bursts, big streams, and packet loss.
  Force it any time with `PW_SIMULATE=1`.
- If you open `frontend/index.html` with **no backend at all**, the page detects
  the dead socket and self-generates traffic so the highway stays busy.

> Only capture on networks you're authorized to monitor. Live mode reads your
> own machine's traffic for visualization; it sends nothing.

## The garage

| Vehicle | Maps to | Tell |
|---|---|---|
| Wedge supercar | ICMP | rare, deliberate, glowing edge outline |
| Van convoy | TCP bulk data | three vans in tight formation |
| Motorcycle | UDP | weaves between lanes, unpredictable |
| Police interceptor | TCP SYN / port scan | fast, lightbar strobing |
| Coupe | HTTP / HTTPS | sleek, common |
| Taxi | DNS | knows every address; glowing roof sign |
| Delivery scooter | ARP | tiny, slow, never leaves the block |
| 18-wheeler | TCP stream > 1 MB | massive, slow, neon-edged trailer |
| Pickup w/ loose cargo | Fragmented packets | jitters; cargo bounces; may crash out |
| Tow truck | Retransmissions | hauls the payload back *against* the flow |

Encodings: **size** = packet bytes · **speed** = TTL · **paint shift** =
latency (bright → faded). A lost packet crashes out in a burst of shards.
Each vehicle also carries an ascii glyph (`^ ≡ ~ ! = + . # % <`) used as its
marker in the legend and the packet feed.

## The dash

- **Speedometer** (bottom-right): live throughput on a retro gauge — needle
  into the magenta redline means a burst.
- **Who's driving** (top-right): live per-vehicle counts.
- **Rearview mirror** (bottom-left): the last packets that rolled past.
- **Click any vehicle** for its license & registration — the raw packet fields.
- **♫ synth**: opt-in synth stab on high-volume bursts (Web Audio, no assets).

## Threat Monitor

PacketWay watches the live stream for suspicious or exploitable traffic and
flags it in real time — in the **Threat Monitor** panel (left), in the 3D scene
(a pulsing magenta wireframe over the offending vehicle), and with a rolling
**threat level** (NOMINAL / ELEVATED / CRITICAL). Heuristics run client-side, so
they work in live, simulated, and offline modes.

| Signal | What it catches |
|---|---|
| Port scan | one host probing many ports with SYNs in a short window |
| SYN flood | abnormally high SYN rate |
| Sensitive service | TCP to Telnet, RDP, SMB, SSH, VNC, MSSQL/MySQL/Postgres, Redis, Mongo, FTP |
| Possible exfil | large outbound (>800 KB) stream to a public host |
| DNS tunneling | high lookup volume from one host |
| ICMP flood | echo bursts |
| Fragmented flood | bursts of fragmented packets |

Click a flagged vehicle to see the finding alongside its raw packet fields.

### AI analysis mode

Click any alert in the Threat Monitor to open a **Threat Analysis** panel
explaining *why* it was flagged, the risk, the associated real-world attacks,
and recommended action — tailored to the alert's actual IPs/ports.

- **Built-in (default):** a curated expert knowledge base renders instantly,
  fully offline. No key required.
- **Live AI (optional):** set `ANTHROPIC_API_KEY` before launching and the
  backend asks the Claude API for a context-specific write-up, which replaces
  the built-in text when it arrives. Falls back to the built-in base on any
  error. Override the model with `PW_MODEL` (default `claude-opus-4-8`).

```bash
# Windows PowerShell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
python backend/server.py
```


## Layout

```
backend/
  server.py        static file server + websocket broadcaster + entry point
  capture.py       scapy live capture (graceful fallback)
  simulator.py     realistic simulated traffic
  classifier.py    packet -> vehicle + latency proxy (single source of truth)
  requirements.txt
frontend/
  index.html
  css/style.css
  js/
    main.js        scene: sun, grid, road, mountains, skyline, render loop
    vehicles.js    procedural vehicle geometry + per-type behavior
    hud.js         speedometer, legend, inspector, synth-stab audio
    threats.js     suspicious-traffic heuristics + alerts
    analysis.js    expert write-ups for each alert type (AI fallback)
    net.js         websocket client + offline fallback generator
```

## Stack

Python 3 · scapy · websockets · Three.js r160 (ES modules from a CDN, no build
step) · vanilla JS/CSS. No frameworks, no bundler. The scene renders into a
texture and a fullscreen ascii pass replaces each 9px cell with a glyph from
the ramp ` .':~+=o*%#@`; type is IBM Plex Mono + Instrument Serif.

Env overrides: `PW_HTTP_PORT`, `PW_WS_PORT`, `PW_HOST`, `PW_SIMULATE=1`,
`PW_RATE` (simulated packets/sec, default 8), `ANTHROPIC_API_KEY`, `PW_MODEL`.
