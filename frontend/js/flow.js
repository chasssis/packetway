// The crossing — a flat view of traffic passing this machine.
//
// One axis, one direction: everything moves left to right. The vertical spine
// in the middle is this machine. Packets on the left are arriving and end at
// the spine; packets on the right leave the spine and exit at the far edge.
// Rows are protocol lanes. A packet is a capsule whose length is its size;
// blue means arriving, white means leaving, red means the threat monitor
// flagged it. A lost packet breaks apart mid-lane.
import { LANES, OTHER } from "./lanes.js";
import { isInbound } from "./direction.js";

const COLOR = {
  in: "#5b9dff", out: "#e6e9ee", threat: "#eb4b4b",
  text: "rgba(255,255,255,0.9)", muted: "#9ea7b1", faint: "rgba(158,167,177,0.55)",
  band: "rgba(193,206,255,0.028)", spine: "rgba(255,255,255,0.16)",
  labelBg: "rgba(27,29,36,0.92)",
};
const FONT = "Roboto, 'Helvetica Neue', 'Segoe UI', Arial, sans-serif";
const GUTTER = 176;     // lane names + arriving counts
const RIGHT = 68;       // leaving counts
const TOP = 60;         // headline row: arriving / this machine / leaving
const BOTTOM = 40;      // key
const MAX_PACKETS = 420;
const WINDOW_MS = 60_000;

const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

function rgba(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
}

export function initFlow(canvas, { onPick } = {}) {
  const ctx = canvas.getContext("2d");
  const lanes = LANES.map(makeLane);
  const laneIndex = new Map(lanes.map((l, i) => [l.key, i]));
  const packets = [], ripples = [], shards = [];
  let W = 0, H = 0, laneH = 0, top = TOP, x0 = 0, x1 = 0, spine = 0;
  let mouse = null, hover = null, lastPacketAt = -Infinity;

  function makeLane(def) {
    return { ...def, heat: 0, tIn: [], tOut: [], rowsIn: [0, 0, 0], rowsOut: [0, 0, 0] };
  }
  function laneOf(key) {
    let i = laneIndex.get(key);
    if (i !== undefined) return i;
    i = laneIndex.get(OTHER.key);
    if (i === undefined) { lanes.push(makeLane(OTHER)); i = lanes.length - 1; laneIndex.set(OTHER.key, i); layout(); }
    laneIndex.set(key, i);
    return i;
  }

  // ---------- geometry ----------
  function layout() {
    const dpr = Math.min(2, devicePixelRatio || 1);
    W = canvas.clientWidth; H = canvas.clientHeight;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    laneH = clamp((H - TOP - BOTTOM) / lanes.length, 30, 88);
    top = TOP + Math.max(0, (H - TOP - BOTTOM - laneH * lanes.length) / 2);
    x0 = GUTTER; x1 = W - RIGHT;
    spine = Math.round((x0 + x1) / 2) + 0.5;
  }
  const laneY = (i) => top + (i + 0.5) * laneH;

  // ---------- intake ----------
  function spawn(p, now) {
    if (packets.length >= MAX_PACKETS) return;
    const li = laneOf(p.vehicle);
    const lane = lanes[li];
    const inbound = isInbound(p);
    const size = p.size || 64;
    const len = clamp(10 + 16 * Math.log10(size / 60), 8, 72);
    const lat = clamp((p.latency_ms ?? 10) / 200, 0, 1);
    const dur = clamp(2.4 * (0.9 + Math.random() * 0.25) * (1 + lat * 0.8), 1.5, 5.5);

    // three sub-rows per lane; take the one that's been quiet longest so
    // capsules stack rather than overlap during a burst
    const rows = inbound ? lane.rowsIn : lane.rowsOut;
    let r = 0;
    for (let i = 1; i < 3; i++) if (rows[i] < rows[r]) r = i;
    rows[r] = now;

    const xs = inbound ? x0 - len : spine;
    const xe = inbound ? spine : x1 + len;
    packets.push({
      p, li, inbound, len, dur, xs, xe, t: 0,
      dy: (r - 1) * laneH * 0.27, x: xs, y: laneY(li),
      threat: p.threat || null, lost: !!p.lost, lossAt: 0.3 + Math.random() * 0.4,
      phase: Math.random() * 6.28, dead: false,
    });
    (inbound ? lane.tIn : lane.tOut).push(now);
    lane.heat = Math.min(1, lane.heat + 0.2);
    if (!inbound) ripples.push({ li, t: 0, inbound: false });
    lastPacketAt = now;
  }

  function shatter(pk) {
    const color = pk.threat ? COLOR.threat : pk.inbound ? COLOR.in : COLOR.out;
    for (let i = 0; i < 6; i++) {
      shards.push({
        x: pk.x - Math.random() * pk.len, y: pk.y,
        vx: (Math.random() - 0.2) * 40, vy: (Math.random() - 0.5) * 60,
        life: 0, color, w: 3 + Math.random() * 4,
      });
    }
  }

  // ---------- simulation ----------
  function update(dt, now) {
    for (const pk of packets) {
      pk.t += dt / pk.dur;
      pk.x = pk.xs + (pk.xe - pk.xs) * pk.t;
      pk.y = laneY(pk.li) + pk.dy;
      if (pk.lost && pk.t > pk.lossAt) { shatter(pk); pk.dead = true; continue; }
      if (pk.t >= 1) {
        if (pk.inbound) ripples.push({ li: pk.li, t: 0, inbound: true });
        pk.dead = true;
      }
    }
    for (let i = packets.length - 1; i >= 0; i--) if (packets[i].dead) packets.splice(i, 1);

    for (const r of ripples) r.t += dt / 0.7;
    for (let i = ripples.length - 1; i >= 0; i--) if (ripples[i].t >= 1) ripples.splice(i, 1);

    for (const s of shards) {
      s.life += dt / 0.7; s.x += s.vx * dt; s.y += s.vy * dt; s.vy += 40 * dt;
    }
    for (let i = shards.length - 1; i >= 0; i--) if (shards[i].life >= 1) shards.splice(i, 1);

    const cut = now - WINDOW_MS;
    for (const l of lanes) {
      l.heat = Math.max(0, l.heat - dt * 0.6);
      while (l.tIn.length && l.tIn[0] < cut) l.tIn.shift();
      while (l.tOut.length && l.tOut[0] < cut) l.tOut.shift();
    }

    hover = null;
    if (mouse) {
      let best = 12;
      for (const pk of packets) {
        if (Math.abs(mouse.y - pk.y) > 9) continue;
        if (mouse.x < pk.x - pk.len - 4 || mouse.x > pk.x + 4) continue;
        const d = Math.abs(mouse.y - pk.y);
        if (d < best) { best = d; hover = pk; }
      }
    }
    canvas.style.cursor = hover ? "pointer" : "default";
  }

  // ---------- drawing ----------
  function capsule(x, y, len, h, r) {
    ctx.beginPath();
    ctx.roundRect(x - len, y - h / 2, len, h, r);
  }

  function drawFrame(now) {
    ctx.clearRect(0, 0, W, H);
    ctx.textBaseline = "middle";

    // lane bands + activity heat
    for (let i = 0; i < lanes.length; i++) {
      const l = lanes[i], y = top + i * laneH;
      if (i % 2 === 0) {
        ctx.fillStyle = COLOR.band;
        ctx.beginPath(); ctx.roundRect(x0, y + 2, x1 - x0, laneH - 4, 6); ctx.fill();
      }
      if (l.heat > 0.01) {
        ctx.fillStyle = `rgba(255,255,255,${l.heat * 0.03})`;
        ctx.beginPath(); ctx.roundRect(x0, y + 2, x1 - x0, laneH - 4, 6); ctx.fill();
      }
    }

    // lane names, arriving counts (left) and leaving counts (right)
    const showSub = laneH >= 46;
    for (let i = 0; i < lanes.length; i++) {
      const l = lanes[i], cy = laneY(i);
      ctx.textAlign = "left";
      ctx.fillStyle = COLOR.text;
      ctx.font = `500 13px ${FONT}`;
      ctx.fillText(l.name, 24, showSub ? cy - 7 : cy);
      if (showSub) {
        ctx.fillStyle = COLOR.muted; ctx.font = `400 11px ${FONT}`;
        ctx.fillText(l.sub, 24, cy + 9);
      }
      ctx.font = `500 12px ${FONT}`;
      ctx.textAlign = "right";
      ctx.fillStyle = l.tIn.length ? COLOR.in : COLOR.faint;
      ctx.fillText(String(l.tIn.length), x0 - 14, cy);
      ctx.textAlign = "left";
      ctx.fillStyle = l.tOut.length ? COLOR.out : COLOR.faint;
      ctx.fillText(String(l.tOut.length), x1 + 14, cy);
    }

    // spine: this machine
    const yTop = top - 4, yBot = top + laneH * lanes.length + 4;
    ctx.strokeStyle = COLOR.spine; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(spine, yTop); ctx.lineTo(spine, yBot); ctx.stroke();

    // headline row
    const hy = TOP - 26;
    ctx.font = `500 13px ${FONT}`;
    ctx.textAlign = "left"; ctx.fillStyle = COLOR.in;
    ctx.fillText("Arriving", x0, hy);
    arrow(x0 + ctx.measureText("Arriving").width + 10, hy, COLOR.in);
    ctx.textAlign = "right"; ctx.fillStyle = COLOR.out;
    ctx.fillText("Leaving", x1 - 26, hy);
    arrow(x1 - 16, hy, COLOR.out);
    ctx.textAlign = "center";
    ctx.fillStyle = COLOR.muted; ctx.font = `400 12px ${FONT}`;
    ctx.fillText("this machine", spine, hy);
    ctx.fillStyle = "#15171c"; ctx.strokeStyle = COLOR.text; ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.arc(spine, hy + 18, 4, 0, 6.2832); ctx.fill(); ctx.stroke();

    // ripples at the spine: a small pulse as a packet arrives or sets off
    for (const r of ripples) {
      const y = laneY(r.li), k = r.t;
      ctx.strokeStyle = rgba(r.inbound ? COLOR.in : COLOR.out, (1 - k) * 0.6);
      ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(spine, y, 3 + k * Math.min(laneH * 0.3, 13), 0, 6.2832); ctx.stroke();
    }

    // packets: trail, glow, body — clipped to the band so capsules slide in
    // under the left edge and out under the right one
    ctx.save();
    ctx.beginPath(); ctx.rect(x0, 0, x1 - x0, H); ctx.clip();
    ctx.lineCap = "round";
    const labelSpans = new Map();   // lane -> [[left, right], ...] of labels drawn this frame
    for (const pk of packets) {
      const base = pk.threat ? COLOR.threat : pk.inbound ? COLOR.in : COLOR.out;
      const h = pk.threat ? 9 : 7;
      let a = 1;
      if (!pk.inbound && pk.t < 0.05) a = pk.t / 0.05;            // sets off from the spine
      if (pk.inbound && pk.t > 0.94) a = (1 - pk.t) / 0.06;        // absorbed at the spine
      if (pk.lost) a *= 1 - Math.max(0, (pk.t - pk.lossAt + 0.12) / 0.12) * 0.5;
      if (pk.threat === "med") a *= 0.85;

      const speed = (pk.xe - pk.xs) / pk.dur;
      const trail = Math.min(speed * 0.3, pk.x - pk.len - pk.xs + pk.len);
      if (trail > 2) {
        const g = ctx.createLinearGradient(pk.x - pk.len - trail, 0, pk.x - pk.len, 0);
        g.addColorStop(0, rgba(base, 0)); g.addColorStop(1, rgba(base, 0.28 * a));
        ctx.strokeStyle = g; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.moveTo(pk.x - pk.len - trail, pk.y); ctx.lineTo(pk.x - pk.len, pk.y); ctx.stroke();
      }

      ctx.fillStyle = rgba(base, 0.16 * a);
      capsule(pk.x + 3, pk.y, pk.len + 6, h + 6, 8); ctx.fill();
      ctx.fillStyle = rgba(base, a);
      capsule(pk.x, pk.y, pk.len, h, 5); ctx.fill();

      if (pk === hover) {
        ctx.strokeStyle = "rgba(255,255,255,0.9)"; ctx.lineWidth = 1.5;
        capsule(pk.x + 3, pk.y, pk.len + 6, h + 6, 8); ctx.stroke();
      }

      if (pk.threat) {
        if (pk.threat === "high") {
          const k = (Math.sin(now / 160 + pk.phase) + 1) / 2;
          ctx.strokeStyle = rgba(COLOR.threat, (0.7 - k * 0.5) * a); ctx.lineWidth = 1.5;
          capsule(pk.x + 5 + k * 4, pk.y, pk.len + 10 + k * 8, h + 10 + k * 8, 12); ctx.stroke();
        }
        // one label per stretch of lane: a burst of flagged packets would
        // otherwise stack a dozen unreadable labels on top of each other
        const label = pk.p.threatReason || "flagged";
        ctx.font = `500 11px ${FONT}`;
        const tw = ctx.measureText(label).width;
        const lx = clamp(pk.x - pk.len / 2, x0 + tw / 2 + 8, x1 - tw / 2 - 8), ly = pk.y - h / 2 - 12;
        const L = lx - tw / 2 - 6, R = lx + tw / 2 + 6;
        let spans = labelSpans.get(pk.li);
        if (!spans) labelSpans.set(pk.li, spans = []);
        if (!spans.some(([sa, sb]) => L < sb + 6 && R > sa - 6)) {
          spans.push([L, R]);
          ctx.fillStyle = COLOR.labelBg;
          ctx.beginPath(); ctx.roundRect(L, ly - 8, tw + 12, 16, 4); ctx.fill();
          ctx.fillStyle = rgba(COLOR.threat, a); ctx.textAlign = "center";
          ctx.fillText(label, lx, ly);
        }
      }
    }

    // shards of lost packets
    for (const s of shards) {
      ctx.fillStyle = rgba(s.color, (1 - s.life) * 0.9);
      ctx.beginPath(); ctx.roundRect(s.x, s.y - 1.5, s.w, 3, 1.5); ctx.fill();
    }
    ctx.restore();

    // key
    const ky = H - 18;
    ctx.font = `400 11px ${FONT}`; ctx.textAlign = "left";
    let kx = x0;
    for (const [c, label] of [[COLOR.in, "arriving"], [COLOR.out, "leaving"], [COLOR.threat, "flagged"]]) {
      ctx.fillStyle = c;
      ctx.beginPath(); ctx.roundRect(kx, ky - 2.5, 14, 5, 2.5); ctx.fill();
      ctx.fillStyle = COLOR.muted;
      ctx.fillText(label, kx + 20, ky);
      kx += 20 + ctx.measureText(label).width + 18;
    }
    ctx.fillStyle = COLOR.muted;
    ctx.fillText("longer capsules carry more bytes; a lost packet breaks apart", kx + 6, ky);
    ctx.textAlign = "right";
    ctx.fillStyle = COLOR.faint;
    ctx.fillText("counts are the last 60 s", x1, ky);

    // quiet wire
    if (now - lastPacketAt > 3000 && packets.length === 0) {
      ctx.textAlign = "center"; ctx.fillStyle = COLOR.muted; ctx.font = `400 13px ${FONT}`;
      ctx.fillText(lastPacketAt === -Infinity ? "Waiting for the first packet" : "Nothing on the wire right now",
                   spine, top + laneH * lanes.length / 2);
    }
  }

  function arrow(x, y, color) {
    ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x + 14, y); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(x + 14, y - 3.5); ctx.lineTo(x + 19, y); ctx.lineTo(x + 14, y + 3.5); ctx.closePath(); ctx.fill();
  }

  // ---------- pointer ----------
  let downXY = null;
  canvas.addEventListener("pointermove", (e) => {
    const r = canvas.getBoundingClientRect();
    mouse = { x: e.clientX - r.left, y: e.clientY - r.top };
  });
  canvas.addEventListener("pointerleave", () => { mouse = null; });
  canvas.addEventListener("pointerdown", (e) => { downXY = [e.clientX, e.clientY]; });
  canvas.addEventListener("pointerup", (e) => {
    if (!downXY) return;
    const moved = Math.hypot(e.clientX - downXY[0], e.clientY - downXY[1]);
    downXY = null;
    if (moved <= 6 && hover && onPick) onPick(hover.p);
  });

  new ResizeObserver(layout).observe(canvas);
  layout();

  return {
    spawn: (p) => spawn(p, performance.now()),
    frame(dt, now) { update(dt, now); drawFrame(now); },
    get count() { return packets.length; },
    capacity: MAX_PACKETS,
  };
}
