import { laneFor } from "./lanes.js";
import { isInbound, remoteOf, human } from "./direction.js";
import { explainLocal } from "./analysis.js";

const IN = "#5b9dff", OUT = "#e6e9ee";

// Safe DOM builders — packet-derived strings go through textContent, never innerHTML.
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

export function initHud() {
  const $ = (id) => document.getElementById(id);
  const badge = $("badge"), feedEl = $("feed-rows");
  const ppsIn = $("pps-in"), ppsOut = $("pps-out"), bwIn = $("bw-in"), bwOut = $("bw-out");
  const loadN = $("load-n"), loadP = $("load-p");
  const bwVal = $("bw-val"), bwSplit = $("bw-split");
  const insp = $("inspector"), inspTitle = $("insp-title"), inspBody = $("insp-body");
  const soundBtn = $("sound-toggle");
  const threatRows = $("threat-rows"), threatLevel = $("threat-level"), threatCount = $("threat-count");
  const anEl = $("analysis"), anTitle = $("an-title"), anSev = $("an-sev"),
        anSource = $("an-source"), anBody = $("an-body"), anClose = $("an-close");

  // ---- rolling 1 s window of packets, split by direction ----
  const samples = [];
  function record(p) { samples.push([performance.now(), p.size || 0, isInbound(p)]); }
  function windowStats() {
    const cut = performance.now() - 1000;
    while (samples.length && samples[0][0] < cut) samples.shift();
    let pin = 0, pout = 0, bin = 0, bout = 0;
    for (const [, b, inb] of samples) { if (inb) { pin++; bin += b; } else { pout++; bout += b; } }
    return { pin, pout, bin, bout };
  }

  // ---- wire feed: the last packets that went past ----
  // Throttled: during a burst every packet would replace the whole list
  // several times a second, and each row starts its slide-in animation
  // faint — the panel read as blank exactly when there was the most to see.
  // Under load the feed becomes a sample, which is what a human can read.
  const FEED_MIN_MS = 90;
  let lastFeedAt = -Infinity;
  function feed(p) {
    const now = performance.now();
    if (!p.threat && now - lastFeedAt < FEED_MIN_MS) return;
    lastFeedAt = now;
    const inb = isInbound(p);
    const li = document.createElement("li");
    if (p.threat) li.classList.add("flagged");
    li.append(
      // into the spine (this machine) vs. out from it, same as the stage
      el("span", "fdir " + (inb ? "in" : "out"), inb ? "⇥" : "↦"),
      el("span", "ftype", p.type || p.protocol || laneFor(p.vehicle).name),
      el("span", "fhost", remoteOf(p)),
      el("span", "fsize", human(p.size)));
    li.title = `${inb ? "arriving from" : "leaving for"} ${remoteOf(p)}`;
    feedEl.prepend(li);
    while (feedEl.children.length > 9) feedEl.lastChild.remove();
  }

  // ---- status badge ----
  // mode -> [label, pill class]; keys are the server's own mode names plus
  // net.js's "offline" when there's no backend at all
  const MODES = {
    live: ["Live", "live"], simulated: ["Simulated", "sim"],
    offline: ["Offline", "off"], pcap: ["Replaying capture", "pcap"],
  };
  function setMode(status, name) {
    const [label, cls] = MODES[status] || [String(status), ""];
    badge.className = "pill " + cls;
    badge.textContent = cls === "pcap" && name ? `Replaying ${name}` : label;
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

    const li = el("div", `alert ${a.severity}`);
    li.append(el("span", "sev"), el("span", "atitle", a.title), el("span", "atime", "now"));
    const detail = el("div", "adetail", a.detail);
    const cue = el("div", "acue", "Analyze");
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
    threatLevel.textContent = { low: "Nominal", elevated: "Elevated", high: "Critical" }[lvl];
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
  let aiUnavailable = false;   // backend answered 204: no API key configured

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
    anSev.className = "pill " + (alert.severity === "high" ? "high" : alert.severity === "med" ? "elevated" : "low");
    anSev.textContent = alert.severity === "high" ? "High" : alert.severity === "med" ? "Medium" : "Low";

    anEl.classList.remove("hidden");

    // a write-up we already fetched for this alert: no second API call
    if (alert.ai) {
      renderSections(parseAI(alert.ai));
      anSource.textContent = "Claude AI analysis";
      anSource.className = "an-source ai";
      return;
    }

    // built-in expert write-up, instantly
    const local = explainLocal(alert);
    renderSections(local.sections);
    anSource.className = "an-source kb";
    if (aiUnavailable) { anSource.textContent = "Expert knowledge base"; return; }
    anSource.textContent = "Expert knowledge base · checking for live AI…";

    // try the backend Claude API; swap in if available and still the active alert
    fetch("/api/explain", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ alert: { severity: alert.severity, kind: alert.kind, title: alert.title, detail: alert.detail, meta: alert.meta } }),
    })
      .then((r) => {
        if (r.status === 204) aiUnavailable = true;
        return r.status === 200 ? r.json() : null;
      })
      .then((d) => {
        if (d && d.text) alert.ai = d.text;       // cache on the alert itself
        if (token !== anToken) return;            // a newer alert was opened
        if (alert.ai) {
          renderSections(parseAI(alert.ai));
          anSource.textContent = "Claude AI analysis";
          anSource.className = "an-source ai";
        } else {
          anSource.textContent = "Expert knowledge base";
        }
      })
      .catch(() => {
        if (token !== anToken) return;
        anSource.textContent = "Expert knowledge base";
      });
  }
  function hideAnalysis() { anEl.classList.add("hidden"); anToken++; }
  anClose.addEventListener("click", hideAnalysis);

  // ---- inspector ----
  function showInspector(p) {
    const lane = laneFor(p.vehicle);
    const inb = isInbound(p);
    inspTitle.textContent = `${p.type || p.protocol || "packet"} ${inb ? "from" : "to"} ${remoteOf(p)}`;
    const fields = [
      ["direction", inb ? "arriving" : "leaving"],
      ["lane", lane.name], ["protocol", p.protocol || "—"], ["type", p.type || "—"],
      ["source", p.src || p.src_ip], ["destination", p.dst || p.dst_ip],
      ["size", human(p.size)], ["ttl", p.ttl ?? "—"], ["flags", p.flags || "—"],
      ["latency", (p.latency_ms ?? "—") + " ms"],
      ["fragmented", p.fragmented ? "yes" : "no"], ["lost", p.lost ? "yes" : "no"],
      ["info", p.info || "—"],
      ["time", p.ts ? new Date(p.ts * 1000).toLocaleTimeString() : "—"],
      ["packet #", p.id ?? "—"],
    ];
    if (p.threat) fields.splice(1, 0, ["flagged", `${p.threat === "high" ? "High" : "Medium"}, ${p.threatReason || "suspicious"}`]);
    inspBody.replaceChildren();
    for (const [k, val] of fields) {
      const dt = document.createElement("dt"); dt.textContent = k;
      const dd = document.createElement("dd"); dd.textContent = val;
      if ((k === "lost" && p.lost) || (k === "fragmented" && p.fragmented) || k === "flagged") dd.className = "warn";
      inspBody.append(dt, dd);
    }
    insp.classList.remove("hidden");
  }
  function hideInspector() { insp.classList.add("hidden"); }
  $("insp-close").addEventListener("click", hideInspector);
  window.addEventListener("keydown", (e) => { if (e.key === "Escape") { hideInspector(); hideAnalysis(); } });

  // ---- throughput: the last 60 seconds, arriving and leaving ----
  const cv = $("spark"), g = cv.getContext("2d");
  const N = 60;
  const bIn = new Float32Array(N), bOut = new Float32Array(N);   // bytes per second
  let curSec = Math.floor(performance.now() / 1000);
  let head = 0;                                   // bucket for the current second
  let sparkHover = null, timeAcc = 0;
  let cssW = 0, cssH = 0;

  function sizeSpark() {
    const dpr = Math.min(2, devicePixelRatio || 1);
    cssW = cv.clientWidth; cssH = cv.clientHeight;
    cv.width = Math.round(cssW * dpr); cv.height = Math.round(cssH * dpr);
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  new ResizeObserver(sizeSpark).observe(cv);
  sizeSpark();

  function bucketize() {
    const sec = Math.floor(performance.now() / 1000);
    while (curSec < sec) { curSec++; head = (head + 1) % N; bIn[head] = 0; bOut[head] = 0; }
    const s = windowStats();
    bIn[head] = s.bin; bOut[head] = s.bout;
    return s;
  }

  cv.addEventListener("pointermove", (e) => {
    const r = cv.getBoundingClientRect();
    sparkHover = Math.round(((e.clientX - r.left) / r.width) * (N - 1));
  });
  cv.addEventListener("pointerleave", () => { sparkHover = null; });

  function drawSpark() {
    const w = cssW, h = cssH, pad = 2;
    let max = 8000;
    for (let i = 0; i < N; i++) max = Math.max(max, bIn[i], bOut[i]);
    const at = (i) => (head + 1 + i) % N;          // oldest first
    const px = (i) => pad + (i / (N - 1)) * (w - pad * 2);
    const py = (v) => h - pad - (v / max) * (h - pad * 2 - 6);

    g.clearRect(0, 0, w, h);
    for (const [buf, color] of [[bOut, OUT], [bIn, IN]]) {
      g.beginPath();
      for (let i = 0; i < N; i++) { const x = px(i), y = py(buf[at(i)]); i ? g.lineTo(x, y) : g.moveTo(x, y); }
      g.strokeStyle = color; g.lineWidth = 2; g.lineJoin = "round"; g.stroke();
      g.lineTo(px(N - 1), h - pad); g.lineTo(px(0), h - pad); g.closePath();
      g.fillStyle = color === IN ? "rgba(91,157,255,0.14)" : "rgba(230,233,238,0.08)";
      g.fill();
    }
    if (sparkHover != null) {
      const x = px(sparkHover);
      g.strokeStyle = "rgba(255,255,255,0.35)"; g.lineWidth = 1;
      g.beginPath(); g.moveTo(x + 0.5, pad); g.lineTo(x + 0.5, h - pad); g.stroke();
      for (const [buf, color] of [[bIn, IN], [bOut, OUT]]) {
        g.fillStyle = color;
        g.beginPath(); g.arc(x, py(buf[at(sparkHover)]), 3.5, 0, 6.2832); g.fill();
      }
    }
  }

  function tick(dt) {
    const s = bucketize();
    ppsIn.textContent = s.pin; ppsOut.textContent = s.pout;
    bwIn.textContent = human(s.bin); bwOut.textContent = human(s.bout);

    if (sparkHover != null) {
      const i = (head + 1 + sparkHover) % N;
      const ago = N - 1 - sparkHover;
      bwVal.textContent = human(bIn[i] + bOut[i]) + "/s";
      bwSplit.textContent = `${ago ? ago + " s ago" : "now"}: ${human(bIn[i])} arriving, ${human(bOut[i])} leaving`;
    } else {
      bwVal.textContent = human(s.bin + s.bout) + "/s";
      bwSplit.textContent = `${human(s.bin)} arriving, ${human(s.bout)} leaving`;
    }
    drawSpark();

    timeAcc += dt;
    if (timeAcc > 0.5) { timeAcc = 0; refreshTimes(); refreshLevel(); }
    maybeSynthStab((s.bin + s.bout) / 1000);
  }

  // ---- synth stab on bursts + alert blip (Web Audio, no assets) ----
  let audio = null, enabled = false, lastStab = 0, avg = 12;
  soundBtn.addEventListener("click", () => {
    enabled = !enabled;
    soundBtn.classList.toggle("on", enabled);
    soundBtn.textContent = `Audio ${enabled ? "on" : "off"}`;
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
  // record() counts a packet for the throughput numbers (called for every
  // packet, at intake); feed() puts it in the wire list (called on drain, for
  // the packets that actually get drawn)
  return { setMode, record, feed, setLoad, tick, showInspector, hideInspector, addThreatAlert };
}
