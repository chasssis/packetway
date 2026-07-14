// WebSocket client for the packet stream, with a built-in fallback generator so
// opening index.html without the backend still shows a living highway.

const WS_PORT = 8765;

function wsURL() {
  const q = new URLSearchParams(location.search).get("ws");
  if (q) return q;
  const host = location.hostname || "localhost";
  return `ws://${host}:${WS_PORT}`;
}

const FALLBACK_LEGEND = [
  ["wedge", "Wedge", "ICMP"], ["convoy", "Van convoy", "TCP bulk"],
  ["bike", "Motorcycle", "UDP"], ["police", "Interceptor", "SYN / scan"],
  ["coupe", "Coupe", "HTTP/HTTPS"], ["taxi", "Taxi", "DNS"],
  ["scooter", "Scooter", "ARP"], ["semi", "18-wheeler", "TCP >1MB"],
  ["pickup", "Pickup", "Fragmented"], ["towtruck", "Tow truck", "Retransmit"],
].map(([key, label, proto]) => ({ key, label, proto }));

const MIX = [["coupe", 28], ["convoy", 16], ["bike", 13], ["taxi", 12],
  ["scooter", 8], ["police", 5], ["wedge", 4], ["pickup", 4], ["towtruck", 4], ["semi", 3]];
const MKEYS = MIX.map((m) => m[0]);
const MW = MIX.map((m) => m[1]);
const MTOT = MW.reduce((a, b) => a + b, 0);

const ri = (a, b) => Math.floor(a + Math.random() * (b - a + 1));
const lan = () => `192.168.1.${ri(2, 254)}`;
const pub = () => `${ri(13, 210)}.${ri(0, 255)}.${ri(0, 255)}.${ri(1, 254)}`;

function pick() {
  let r = Math.random() * MTOT;
  for (let i = 0; i < MKEYS.length; i++) { r -= MW[i]; if (r <= 0) return MKEYS[i]; }
  return "coupe";
}

let _id = 1;
function fakePacket() {
  const vehicle = pick();
  const local = lan(), remote = pub();
  const p = {
    kind: "packet", id: _id++, vehicle, protocol: "TCP", type: "TCP",
    src_ip: local, dst_ip: remote, sport: ri(49152, 65535), dport: 443,
    ttl: 64, flags: "PA", fragmented: false, lost: false,
    latency_ms: +(4 + Math.random() * 36).toFixed(1), size: 600,
    ts: Date.now() / 1000, info: "",
  };
  if (vehicle === "coupe") { const s = Math.random() < 0.7; p.dport = s ? 443 : 80; p.type = s ? "HTTPS" : "HTTP"; p.size = ri(400, 1460); }
  else if (vehicle === "convoy") { p.size = ri(900, 1460); }
  else if (vehicle === "bike") { p.protocol = "UDP"; p.type = "UDP"; p.dport = ri(20000, 60000); p.size = ri(120, 900); p.lost = Math.random() < 0.06; p.latency_ms = +(2 + Math.random() * 58).toFixed(1); }
  else if (vehicle === "taxi") { p.protocol = "UDP"; p.type = "DNS"; p.dport = 53; p.dst_ip = "8.8.8.8"; p.size = ri(60, 180); p.info = "DNS A? github.com"; }
  else if (vehicle === "scooter") { p.protocol = "ARP"; p.type = "ARP"; p.dst_ip = `192.168.1.${ri(2, 254)}`; p.sport = null; p.dport = null; p.ttl = null; p.size = 60; }
  else if (vehicle === "police") { p.flags = "S"; p.dport = [22, 23, 445, 3389, 8080][ri(0, 4)]; p.size = 60; p.ttl = 128; p.info = `SYN -> ${remote}:${p.dport}`; }
  else if (vehicle === "wedge") { p.protocol = "ICMP"; p.type = "ICMP"; p.dst_ip = "1.1.1.1"; p.sport = null; p.dport = null; p.size = 84; p.lost = Math.random() < 0.05; p.latency_ms = +(5 + Math.random() * 110).toFixed(1); }
  else if (vehicle === "pickup") { p.fragmented = true; p.size = ri(1200, 1500); p.lost = Math.random() < 0.18; }
  else if (vehicle === "towtruck") { p.size = ri(500, 1200); p.info = "retransmit"; }
  else if (vehicle === "semi") { p.size = ri(1_100_000, 4_500_000); p.ttl = 118; p.info = `TCP stream ${(p.size / 1e6).toFixed(1)}MB`; }
  if (["coupe", "convoy", "semi", "bike", "towtruck"].includes(vehicle) && Math.random() < 0.65) {
    [p.src_ip, p.dst_ip] = [p.dst_ip, p.src_ip];
    [p.sport, p.dport] = [p.dport, p.sport];
  }
  p.src = p.sport ? `${p.src_ip}:${p.sport}` : p.src_ip;
  p.dst = p.dport ? `${p.dst_ip}:${p.dport}` : p.dst_ip;
  return p;
}

export function connect({ onHello, onPacket, onStatus }) {
  let ws = null, retries = 0, fallback = null, closed = false;

  function startFallback() {
    if (fallback) return;
    onHello({ mode: "offline", iface: null, legend: FALLBACK_LEGEND });
    onStatus("offline");
    const tick = () => {
      if (closed || !fallback) return;
      const burst = Math.random() < 0.12 ? ri(2, 4) : 1;
      for (let i = 0; i < burst; i++) onPacket(fakePacket());
      fallback = setTimeout(tick, 40 + Math.random() * 160);
    };
    fallback = setTimeout(tick, 200);
  }
  function stopFallback() { if (fallback) { clearTimeout(fallback); fallback = null; } }

  function open() {
    if (closed) return;
    try { ws = new WebSocket(wsURL()); }
    catch { return scheduleReconnect(); }

    ws.onopen = () => { retries = 0; stopFallback(); };
    ws.onmessage = (ev) => {
      let msg; try { msg = JSON.parse(ev.data); } catch { return; }
      if (msg.kind === "hello") { onHello(msg); onStatus(msg.mode, msg.pcap_name); }
      else if (msg.kind === "packet") onPacket(msg);
      else if (msg.kind === "status") onStatus(msg.mode, msg.name);
    };
    ws.onclose = () => scheduleReconnect();
    ws.onerror = () => { try { ws.close(); } catch {} };
  }

  function scheduleReconnect() {
    if (closed) return;
    retries++;
    if (retries >= 3) startFallback();           // give up waiting; animate locally
    setTimeout(open, Math.min(800 * retries, 4000));
  }

  open();
  return { close() { closed = true; stopFallback(); try { ws && ws.close(); } catch {} } };
}
