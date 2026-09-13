import { initFlow } from "./flow.js";
import { initHud } from "./hud.js";
import { connect } from "./net.js";
import { initReplay } from "./replay.js";
import { initThreatMonitor } from "./threats.js";

const hud = initHud();
const flow = initFlow(document.getElementById("scene"), { onPick: (p) => hud.showInspector(p) });
const monitor = initThreatMonitor({ onAlert: (a) => hud.addThreatAlert(a) });
const replay = initReplay();

function setMode(mode, name) { hud.setMode(mode, name); replay.setMode(mode); }

// packets queue up here and are released a few per frame so a burst reads as
// a burst on screen instead of a single overlapping clump
const incoming = [];
connect({
  onHello: (m) => setMode(m.mode, m.pcap_name),
  onStatus: setMode,
  onPacket: (p) => {
    // inspect and count at intake, not on drain: during a flood — exactly
    // when the heuristics and the throughput numbers matter — packets past
    // the render budget are dropped
    const flag = monitor.inspect(p);
    if (flag) { p.threat = flag.level; p.threatReason = flag.reason; }
    hud.record(p);
    if (incoming.length < 260) incoming.push(p);
  },
});

let last = performance.now();
function frame(now) {
  const dt = Math.min(0.05, (now - last) / 1000); last = now;

  let budget = 12;
  while (incoming.length && budget-- > 0) {
    const p = incoming.shift();
    hud.feed(p);
    flow.spawn(p);
  }

  flow.frame(dt, now);
  hud.setLoad(flow.count, flow.capacity);
  hud.tick(dt);
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);
