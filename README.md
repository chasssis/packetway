# PacketWay

What this machine is saying, and to whom. PacketWay captures the packets
crossing your network interface and draws them as they happen: one flat
crossing, everything moving left to right, a vertical spine in the middle for
this machine. Packets arriving from the network come in on the left and end at
the spine; packets leaving set off from the spine and exit on the right. Each
row is a protocol lane. A packet is a capsule whose length is its size, blue
when arriving, white when leaving, red when the threat monitor flagged it. A
lost packet breaks apart mid-lane.

```
Python (scapy + websockets)  ─►  WebSocket  ─►  2D canvas crossing
   capture / simulate / replay    packet JSON      lanes + sidebar
```

## Run

```bash
cd packetway            # the repo root (wherever you cloned it)
python -m venv venv
venv\Scripts\Activate.ps1          # Windows PowerShell
pip install -r backend/requirements.txt
python backend/server.py
```

On Windows, `start_packetway.bat` does the launch for you (it uses `venv\`
if present, otherwise your system Python).

Then open **http://localhost:8000**.

The backend serves the frontend *and* the packet stream, so that one command is
all you need. Stop with `Ctrl+C`.

### Live capture, simulation, replay

- **Live capture** runs when `scapy` is installed **and** you're root/admin
  **and** an interface is available. On Windows that also needs
  [Npcap](https://npcap.com/). Run the terminal as Administrator.
- Otherwise the server falls back to **realistic simulated traffic**: a
  believable mix of HTTP/DNS/UDP/ARP with bursts, big streams, and packet loss.
  Force it any time with `PW_SIMULATE=1`.
- **Replay a capture**: the toolbar button uploads a `.pcap` / `.pcapng` file
  and plays it through the same pipeline at its original timing, with
  pause, speed (0.5× to 10×) and stop controls. Needs `scapy` on the server
  (admin rights are not required). Uploading a second file supersedes the
  first; the ambient feed resumes when the replay ends.
- If you open `frontend/index.html` with **no backend at all**, the page detects
  the dead socket and self-generates traffic so the crossing stays busy.

> Only capture on networks you're authorized to monitor. Live mode reads your
> own machine's traffic for visualization; it sends nothing.

## The crossing

| Lane | Traffic |
|---|---|
| Web | HTTP and HTTPS |
| TCP data | other TCP with payload |
| Large transfers | a TCP flow that has passed 1 MB |
| UDP | realtime, games, VPN |
| DNS | name lookups (port 53 / 5353) |
| ICMP | ping and errors |
| ARP | who-has on the LAN |
| Retransmits | TCP resends of a sequence already seen |
| Fragmented | split IP packets |
| SYN probes | connection attempts (pure SYN) |
| Other | GRE, ESP, IGMP, anything else |

Everyday traffic sits at the top, the odd stuff at the bottom, so a busy lower
half reads as "something unusual is happening". Encodings: **length** = packet
bytes (log scale) · **pace** = latency proxy from the TTL · **colour** =
direction, red for flagged. Per-lane counts on either side are the last 60 s.
Direction is inferred from address scope (private to public is leaving,
public to private is arriving), since a capture doesn't know its own address.

## The sidebar and toolbar

- **Toolbar**: arriving and leaving packets/s and bytes/s, how much of the
  render budget is in use, the replay button, and an opt-in audio toggle
  (a synth stab on bursts, a blip on high-severity alerts; Web Audio, no assets).
- **Threat monitor**: rolling alerts and a threat level (Nominal / Elevated /
  Critical) from the last 12 s.
- **Throughput**: bytes per second over the last minute, arriving and
  leaving, hover for a reading.
- **Wire**: the last packets that went past.
- **Click any packet** on the crossing for its raw fields.

## Threat monitor

Heuristics run client-side over rolling windows, so they work in live,
simulated, replay and offline modes alike.

| Signal | What it catches |
|---|---|
| Port scan | one host probing 8+ ports with SYNs in 4 s |
| SYN flood | 40+ SYNs in 3 s |
| Sensitive service | a new connection (SYN) to Telnet, RDP, SMB, SSH, VNC, MSSQL/MySQL/Postgres, Redis, Mongo, FTP, MS-RPC, NetBIOS |
| Possible exfil | a >1 MB flow leaving for a public host |
| DNS tunneling | 25+ lookups from one client in 5 s |
| ICMP flood | 20+ echoes in 3 s |
| Fragmented flood | 12+ fragmented packets in 4 s |

### Analysis

Click any alert for a **Threat analysis** write-up: what happened, why it was
flagged, the risk and associated attacks, and what to do, tailored to the
alert's actual IPs/ports.

- **Built-in (default):** a curated knowledge base renders instantly, fully
  offline. No key required.
- **Live AI (optional):** set `ANTHROPIC_API_KEY` before launching and the
  backend asks the Claude API for a context-specific write-up, which replaces
  the built-in text when it arrives (once per alert; it's cached). Falls back
  to the built-in base on any error. Override the model with `PW_MODEL`
  (default `claude-opus-4-8`).

```bash
# Windows PowerShell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
python backend/server.py
```

## Layout

```
backend/
  server.py        static file server + websocket broadcaster + HTTP API + entry point
  capture.py       scapy live capture (graceful fallback)
  simulator.py     realistic simulated traffic
  classifier.py    packet -> traffic class + latency proxy (single source of truth)
  pcapreplay.py    replay an uploaded .pcap through the same pipeline
  tests/           unittest suite
  requirements.txt
frontend/
  index.html
  css/style.css
  js/
    main.js        wires the modules together; intake queue + render loop
    flow.js        the crossing: lanes, capsules, ripples, shards, hover/click
    lanes.js       lane table (keys match the backend classifier)
    direction.js   arriving vs. leaving, remote endpoint, byte formatting
    hud.js         toolbar stats, wire feed, threat list, analysis + inspector panels, audio
    threats.js     suspicious-traffic heuristics + alerts
    analysis.js    expert write-ups for each alert type (AI fallback)
    replay.js      capture upload + transport controls
    net.js         websocket client + offline fallback generator
```

## Stack

Python 3 · scapy · websockets · vanilla JS on a 2D canvas · CSS grid. No
frameworks, no bundler, no build step. Dash styled after csfloat.com: dark
panels, Roboto, blue for live state, red reserved for threats.

Env overrides: `PW_HTTP_PORT`, `PW_WS_PORT`, `PW_HOST`, `PW_SIMULATE=1`,
`PW_RATE` (simulated packets/sec, default 8), `PW_IFACE`, `ANTHROPIC_API_KEY`,
`PW_MODEL`. The frontend discovers a changed `PW_WS_PORT` via `/api/state`; a
`?ws=` query parameter on the page URL overrides the socket address entirely.

### HTTP API

| Endpoint | |
|---|---|
| `GET /api/state` | mode, websocket port, replay progress, interfaces |
| `POST /api/explain` | `{alert}` → `{text}` from the Claude API, `204` when no key is set |
| `POST /api/pcap?name=` | raw capture file body (≤ 250 MB); starts a replay |
| `POST /api/pcap/control` | `{action: pause \| resume \| stop}` or `{action: speed, speed: 0.1–50}` |

Browser requests to the POST endpoints and the websocket must come from this
server's own origin. Both the `Origin` and `Host` headers are checked against
the server's own names, so a DNS-rebinding page can't drive it.

## Tests

```bash
python -m unittest discover -s backend/tests -v
```

The suite covers the classifier, the simulator's packet schema, the capture
callback's error handling, the PCAP replay control logic (stop / pause /
supersede / pacing), the origin policy, the JSON body handling, the explain
endpoint and the batched broadcaster. It runs without scapy or websockets
installed; tests needing them skip themselves.
