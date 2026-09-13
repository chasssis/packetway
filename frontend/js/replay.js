// PCAP replay — upload a saved capture and drive it (pause / speed / stop)
// through the backend's /api/pcap endpoints. The server broadcasts a status
// change when a replay starts and ends; setMode() follows that to show or hide
// the transport controls. Hidden entirely when there's no backend.
const $ = (id) => document.getElementById(id);

export function initReplay() {
  const btn = $("replay-btn"), file = $("replay-file"), bar = $("replay-bar"),
        pauseBtn = $("replay-pause"), speedSel = $("replay-speed"),
        stopBtn = $("replay-stop"), prog = $("replay-progress");
  let active = false, paused = false, poll = null, note = null, checked = false;

  // replay needs scapy on the server; don't offer a button that can only fail
  async function checkAvailable() {
    checked = true;
    try {
      const r = await fetch("/api/state");
      if (r.ok && (await r.json()).replay_available === false) btn.hidden = true;
    } catch { /* keep the button; the upload will report the error */ }
  }

  function say(text, ms) {
    btn.textContent = text;
    clearTimeout(note);
    if (ms) note = setTimeout(() => { btn.textContent = "Replay a capture…"; btn.disabled = false; }, ms);
  }

  btn.addEventListener("click", () => file.click());
  file.addEventListener("change", async () => {
    const f = file.files && file.files[0];
    file.value = "";
    if (!f) return;
    btn.disabled = true;
    say("Uploading…");
    try {
      const r = await fetch(`/api/pcap?name=${encodeURIComponent(f.name)}`, { method: "POST", body: f });
      if (!r.ok) {
        const e = await r.json().catch(() => ({}));
        throw new Error(e.error || `upload failed (${r.status})`);
      }
      say("Replay a capture…"); btn.disabled = false;
    } catch (e) {
      say(e.message || "Upload failed", 4000);
    }
  });

  async function control(body) {
    try {
      await fetch("/api/pcap/control", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
    } catch { /* the status broadcast will tell us where things stand */ }
  }
  pauseBtn.addEventListener("click", () => {
    paused = !paused;
    pauseBtn.textContent = paused ? "Resume" : "Pause";
    control({ action: paused ? "pause" : "resume" });
  });
  speedSel.addEventListener("change", () => control({ action: "speed", speed: +speedSel.value }));
  stopBtn.addEventListener("click", () => control({ action: "stop" }));

  async function refresh() {
    try {
      const r = await fetch("/api/state");
      if (!r.ok) return;
      const pc = (await r.json()).pcap || {};
      prog.textContent = pc.total ? `${pc.sent} / ${pc.total}` : `${pc.sent || 0} packets`;
    } catch { /* leave the last reading */ }
  }

  function setMode(mode) {
    btn.hidden = mode === "offline";
    if (mode !== "offline" && !checked) checkAvailable();
    const on = mode === "pcap";
    if (on === active) return;
    active = on;
    bar.hidden = !on;
    clearInterval(poll); poll = null;
    if (on) {
      paused = false; pauseBtn.textContent = "Pause"; speedSel.value = "1";
      prog.textContent = "";
      refresh(); poll = setInterval(refresh, 1000);
    }
  }

  return { setMode };
}
