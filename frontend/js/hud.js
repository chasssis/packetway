import { VEHICLES } from "./vehicles.js";
import { explainLocal } from "./analysis.js";

const PRIV = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const isInbound = (p) => PRIV.test(p.dst_ip || "");

function human(b) {
  if (b == null) return "—";
  if (b >= 1e6) return (b / 1e6).toFixed(1) + " MB";
  if (b >= 1e3) return (b / 1e3).toFixed(1) + " KB";
  return Math.round(b) + " B";
}

// Safe DOM builders — packet-derived strings go through textContent, never innerHTML.
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

export function initHud() {
  const $ = (id) => document.getElementById(id);
  const badge = $("badge"), legendEl = $("legend-rows"), feedEl = $("feed-rows");
  const ppsIn = $("pps-in"), ppsOut = $("pps-out"), bwIn = $("bw-in"), bwOut = $("bw-out");
  const loadN = $("load-n"), loadP = $("load-p"), bwVal = $("bw-val");
  const insp = $("inspector"), inspTitle = $("insp-title"), inspBody = $("insp-body");
  const soundBtn = $("sound-toggle");
  const threatRows = $("threat-rows"), threatLevel = $("threat-level"), threatCount = $("threat-count");
  const anEl = $("analysis"), anTitle = $("an-title"), anSev = $("an-sev"),
        anSource = $("an-source"), anBody = $("an-body"), anClose = $("an-close");

  // ---- rolling 1s window of packets, split by direction ----
  const samples = [];
  function record(p) { samples.push([performance.now(), p.size || 0, isInbound(p)]); }
  function windowStats() {
    const cut = performance.now() - 1000;
    while (samples.length && samples[0][0] < cut) samples.shift();
    let pin = 0, pout = 0, bin = 0, bout = 0;
    for (const [, b, inb] of samples) { if (inb) { pin++; bin += b; } else { pout++; bout += b; } }
    return { pin, pout, bin, bout, kbps: (bin + bout) / 1024 };
  }

  // ---- legend ----
  const rows = {};
  function setLegend(legend) {
    legendEl.replaceChildren();
    for (const item of legend) {
      const c = VEHICLES[item.key] || { glyph: "?" };
      const row = el("div", "leg-row idle");
      const ct = el("span", "ct", "0");
      row.append(el("span", "dot", c.glyph || "?"), el("span", "nm", item.label),
                 el("span", "pr", item.proto), ct);
      legendEl.appendChild(row);
      rows[item.key] = { el: row, ct, n: 0 };
    }
  }

  // ---- recent-packets feed ----
  function feed(p) {
    const c = VEHICLES[p.vehicle] || { glyph: "?" };
    const li = document.createElement("li");
    if (p.threat) li.classList.add("flagged");
    li.append(
      el("span", "fdot", c.glyph || "?"),
      el("span", "ftype", p.type || p.protocol || "?"),
      el("span", "fdir", isInbound(p) ? "↓ in" : "↑ out"),
      el("span", "fsize", human(p.size)));
    feedEl.prepend(li);
    while (feedEl.children.length > 12) feedEl.lastChild.remove();
  }

  function onPacket(p) {
    record(p);
    const r = rows[p.vehicle];
    if (r) { r.n++; r.ct.textContent = r.n; r.el.classList.remove("idle"); }
    feed(p);
  }

  // ---- status badge ----
  function setMode(status) {
    badge.classList.remove("sim", "off");
    if (status === "sim") badge.classList.add("sim");
    if (status === "off") badge.classList.add("off");
    badge.textContent = { live: "[live]", sim: "[simulated]", off: "[offline]" }[status] || `[${status}]`;
  }

  function setLoad(n, max) {
    loadN.textContent = n;
    loadP.textContent = Math.round((n / max) * 100) + "%";
  }

  // ===================== THREAT MONITOR =====================
  const alerts = [];           // {severity, kind, title, detail, meta, ts}
  let totalThreats = 0;

  function addThreatAlert(a) {
    alerts.unshift(a);
    if (alerts.length > 40) alerts.pop();
    totalThreats++;
    if (threatCount) threatCount.textContent = totalThreats;

    const li = el("li", `alert ${a.severity}`);
    li.append(el("span", "sev"), el("span", "atitle", a.title), el("span", "atime", "now"));
    const detail = el("div", "adetail", a.detail);
    const cue = el("div", "acue", "[analyze] →");
    const wrap = el("div", "alert-wrap");
    wrap.append(li, detail, cue);
    wrap.dataset.ts = a.ts;
    wrap.setAttribute("role", "button");
    wrap.tabIndex = 0;
    wrap.addEventListener("click", () => openAnalysis(a));
    wrap.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openAnalysis(a); } });
    threatRows.prepend(wrap);
    while (threatRows.children.length > 8) threatRows.lastChild.remove();
    if (a.severity === "high") alertBlip();
    refreshLevel();
  }

  function refreshLevel() {
    const cut = Date.now() - 12000;
    let lvl = "low";
    for (const a of alerts) {
      if (a.ts < cut) break;
      if (a.severity === "high") { lvl = "high"; break; }
      if (a.severity === "med") lvl = "elevated";
    }
    if (!threatLevel) return;
    threatLevel.classList.remove("low", "elevated", "high");
    threatLevel.classList.add(lvl);
    threatLevel.textContent = { low: "NOMINAL", elevated: "ELEVATED", high: "CRITICAL" }[lvl];
  }

  function refreshTimes() {
    const now = Date.now();
    for (const wrap of threatRows.children) {
      const t = +wrap.dataset.ts;
      const s = Math.max(0, Math.round((now - t) / 1000));
      const txt = s < 1 ? "now" : s < 60 ? s + "s" : Math.floor(s / 60) + "m";
      const span = wrap.querySelector(".atime");
      if (span) span.textContent = txt;
    }
  }

  // ===================== THREAT ANALYSIS PANEL =====================
  let anToken = 0;

  function renderSections(sections) {
    anBody.replaceChildren();
    for (const s of sections) {
      const sec = el("div", "an-sec");
      if (s.h) sec.append(el("div", "an-h", s.h));
      sec.append(el("div", "an-b", s.body));
      anBody.append(sec);
    }
  }

  // turn the AI's "Label: text" lines into the same sectioned layout
  function parseAI(text) {
    const out = [];
    for (const chunk of text.split(/\n{1,}/)) {
      const line = chunk.trim();
      if (!line) continue;
      const m = line.match(/^([A-Za-z'][\w' &]{2,40}):\s*([\s\S]*)$/);
      if (m) out.push({ h: m[1].trim(), body: m[2].trim() });
      else if (out.length) out[out.length - 1].body += " " + line;
      else out.push({ h: "", body: line });
    }
    return out.length ? out : [{ h: "", body: text }];
  }

  function openAnalysis(alert) {
    const token = ++anToken;
    anTitle.textContent = alert.title;
    anSev.className = "level " + (alert.severity === "high" ? "high" : alert.severity === "med" ? "elevated" : "low");
    anSev.textContent = alert.severity === "high" ? "HIGH" : alert.severity === "med" ? "MEDIUM" : "LOW";

    // built-in expert write-up, instantly
    const local = explainLocal(alert);
    renderSections(local.sections);
    anSource.textContent = "Expert knowledge base · checking for live AI…";
    anSource.className = "an-source kb";
    anEl.classList.remove("hidden");

    // try the backend Claude API; swap in if available and still the active alert
    fetch("/api/explain", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ alert }),
    })
      .then((r) => (r.status === 200 ? r.json() : null))
      .then((d) => {
        if (token !== anToken) return;            // a newer alert was opened
        if (d && d.text) {
          renderSections(parseAI(d.text));
          anSource.textContent = "Claude AI analysis";
          anSource.className = "an-source ai";
        } else {
          anSource.textContent = "Expert knowledge base";
          anSource.className = "an-source kb";
        }
      })
      .catch(() => {
        if (token !== anToken) return;
        anSource.textContent = "Expert knowledge base";
        anSource.className = "an-source kb";
      });
  }
  function hideAnalysis() { anEl.classList.add("hidden"); anToken++; }
  anClose.addEventListener("click", hideAnalysis);

  // ---- inspector ----
  function showInspector(p) {
    const v = VEHICLES[p.vehicle];
    inspTitle.textContent = `${p.type || p.protocol || "packet"} · ${v ? v.label : p.vehicle}`;
    const fields = [
      ["type", p.type], ["vehicle", v ? v.label : p.vehicle], ["protocol", p.protocol],
      ["source", p.src || p.src_ip], ["destination", p.dst || p.dst_ip],
      ["direction", isInbound(p) ? "inbound" : "outbound"],
      ["size", human(p.size)], ["ttl", p.ttl ?? "—"], ["flags", p.flags || "—"],
      ["latency", (p.latency_ms ?? "—") + " ms"],
      ["fragmented", p.fragmented ? "yes" : "no"], ["lost", p.lost ? "yes" : "no"],
      ["info", p.info || "—"],
      ["time", p.ts ? new Date(p.ts * 1000).toLocaleTimeString() : "—"],
      ["packet #", p.id ?? "—"],
    ];
    if (p.threat) fields.splice(2, 0, ["⚠ threat", `${p.threat.toUpperCase()} · ${p.threatReason || "flagged"}`]);
    inspBody.replaceChildren();
    for (const [k, val] of fields) {
      const dt = document.createElement("dt"); dt.textContent = k;
      const dd = document.createElement("dd"); dd.textContent = val;
      if ((k === "lost" && p.lost) || (k === "fragmented" && p.fragmented) || k === "⚠ threat") dd.className = "warn";
      inspBody.append(dt, dd);
    }
    insp.classList.remove("hidden");
  }
  function hideInspector() { insp.classList.add("hidden"); }
  $("insp-close").addEventListener("click", hideInspector);
  window.addEventListener("keydown", (e) => { if (e.key === "Escape") { hideInspector(); hideAnalysis(); } });

  // ---- speedometer: bandwidth as a dash gauge ----
  const cv = $("gauge"), g = cv.getContext("2d");
  const W = cv.width, H = cv.height;
  const cx = W / 2, cy = H - 18, R = Math.min(W / 2 - 10, H - 34);
  let needle = 0, dynMax = 16, timeAcc = 0;
  const A0 = Math.PI, A1 = 2 * Math.PI;
  const ang = (t) => A0 + t * (A1 - A0);

  function renderGauge(dt) {
    const s = windowStats();
    ppsIn.textContent = s.pin; ppsOut.textContent = s.pout;
    bwIn.textContent = human(s.bin); bwOut.textContent = human(s.bout);
    bwVal.textContent = s.kbps.toFixed(1);

    dynMax = Math.max(s.kbps, dynMax * 0.95, 12);
    const target = Math.min(1, s.kbps / dynMax);
    needle += (target - needle) * Math.min(1, dt * 6);

    g.clearRect(0, 0, W, H);
    g.lineWidth = 1; g.lineCap = "butt";
    g.strokeStyle = "rgba(232,232,232,0.28)";
    g.beginPath(); g.arc(cx, cy, R, A0, ang(0.78)); g.stroke();
    g.strokeStyle = "rgba(240,106,208,0.6)";                 // magenta redline
    g.beginPath(); g.arc(cx, cy, R, ang(0.78), A1); g.stroke();

    for (let i = 0; i <= 20; i++) {
      const t = i / 20, major = i % 5 === 0, a = ang(t);
      const r1 = R - (major ? 10 : 5), r2 = R - 1;
      g.strokeStyle = t > 0.78 ? "rgba(240,106,208,0.85)" : "rgba(232,232,232,0.5)";
      g.lineWidth = 1;
      g.beginPath();
      g.moveTo(cx + Math.cos(a) * r1, cy + Math.sin(a) * r1);
      g.lineTo(cx + Math.cos(a) * r2, cy + Math.sin(a) * r2);
      g.stroke();
    }

    const na = ang(needle);
    g.strokeStyle = "#ffffff"; g.lineWidth = 1.5;
    g.beginPath(); g.moveTo(cx, cy);
    g.lineTo(cx + Math.cos(na) * (R - 14), cy + Math.sin(na) * (R - 14));
    g.stroke();
    g.fillStyle = "#0a0a0a"; g.strokeStyle = "#8c8c8c"; g.lineWidth = 1;
    g.beginPath(); g.arc(cx, cy, 4, 0, Math.PI * 2); g.fill(); g.stroke();

    timeAcc += dt;
    if (timeAcc > 0.5) { timeAcc = 0; refreshTimes(); refreshLevel(); }
    maybeSynthStab(s.kbps);
  }

  // ---- synth stab on bursts + alert blip (Web Audio, no assets) ----
  let audio = null, enabled = false, lastStab = 0, avg = 12;
  soundBtn.addEventListener("click", () => {
    enabled = !enabled;
    soundBtn.classList.toggle("on", enabled);
    soundBtn.textContent = `[♫ audio: ${enabled ? "on" : "off"}]`;
    if (enabled && !audio) { try { audio = new (window.AudioContext || window.webkitAudioContext)(); } catch { audio = null; } }
    if (enabled && audio && audio.state === "suspended") audio.resume();
  });
  function maybeSynthStab(k) {
    avg = avg * 0.98 + k * 0.02;
    const now = performance.now();
    if (enabled && audio && k > Math.max(48, avg * 1.9) && now - lastStab > 6000) { lastStab = now; synthStab(); }
  }
  function synthStab() {
    const t0 = audio.currentTime;
    const out = audio.createGain();
    out.gain.setValueAtTime(0.0001, t0);
    out.gain.exponentialRampToValueAtTime(0.1, t0 + 0.04);
    out.gain.exponentialRampToValueAtTime(0.0001, t0 + 1.4);
    const lp = audio.createBiquadFilter();
    lp.type = "lowpass";
    lp.frequency.setValueAtTime(2000, t0);
    lp.frequency.exponentialRampToValueAtTime(200, t0 + 1.3);
    lp.Q.value = 5;
    out.connect(lp); lp.connect(audio.destination);
    for (const f of [110, 146.8, 220]) {
      const o = audio.createOscillator();
      o.type = "sawtooth"; o.frequency.value = f;
      o.detune.value = (Math.random() - 0.5) * 8;
      o.connect(out); o.start(t0); o.stop(t0 + 1.5);
    }
  }
  function alertBlip() {
    if (!enabled || !audio) return;
    const t0 = audio.currentTime;
    const o = audio.createOscillator(), gn = audio.createGain();
    o.type = "square"; o.frequency.setValueAtTime(880, t0);
    o.frequency.setValueAtTime(660, t0 + 0.08);
    gn.gain.setValueAtTime(0.06, t0);
    gn.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.22);
    o.connect(gn); gn.connect(audio.destination);
    o.start(t0); o.stop(t0 + 0.24);
  }

  refreshLevel();
  return { setLegend, setMode, onPacket, setLoad, renderGauge, showInspector, hideInspector, addThreatAlert };
}
