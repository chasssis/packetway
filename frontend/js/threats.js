// Threat monitor — watches the packet stream for suspicious / exploitable
// traffic using lightweight heuristics over rolling time windows. Runs entirely
// client-side so it works in live, simulated, and offline modes alike.
//
// inspect(packet) returns {level, reason} when THIS packet is itself suspicious
// (used to paint its capsule red on the wire), or null. Distinct findings are
// also pushed to onAlert() — deduped with a cooldown so the log isn't spammed.
// Each alert carries {severity, kind, title, detail, meta, ts}; `kind` keys the
// AI/expert analysis write-up and `meta` holds the raw values for templating.
import { isOutbound } from "./direction.js";

// dport -> [service, severity]
const SENSITIVE = {
  21:   ["FTP", "med"],
  22:   ["SSH", "med"],
  23:   ["Telnet", "high"],
  135:  ["MS-RPC", "med"],
  139:  ["NetBIOS", "med"],
  445:  ["SMB", "high"],
  1433: ["MSSQL", "med"],
  3306: ["MySQL", "med"],
  3389: ["RDP", "high"],
  5432: ["PostgreSQL", "med"],
  5900: ["VNC", "high"],
  6379: ["Redis", "high"],
  27017:["MongoDB", "high"],
};

const isSyn = (p) => {
  const f = p.flags || "";
  return p.protocol === "TCP" && f.includes("S") && !f.includes("A");
};

// per-host state is pruned on access; this is how often the hosts themselves
// are swept out, so a long live session doesn't accumulate one entry per
// address ever seen
const SWEEP_MS = 30_000;

export function initThreatMonitor({ onAlert } = {}) {
  const synByHost = new Map();   // src_ip -> [[t, dport], ...]
  const dnsByHost = new Map();   // client ip -> [t, ...]
  const icmp = [];               // [t, ...]
  const frags = [];              // [t, ...]
  const synAll = [];             // [t, ...]
  const cooldown = new Map();    // alertKey -> [last fired ms, cooldown ms]
  let lastSweep = 0;

  const now = () => performance.now();
  const prune = (arr, span) => { const cut = now() - span; while (arr.length && arr[0][0] < cut) arr.shift(); };
  const pruneFlat = (arr, span) => { const cut = now() - span; while (arr.length && arr[0] < cut) arr.shift(); };

  function sweep(t) {
    lastSweep = t;
    for (const [host, list] of synByHost) { prune(list, 4000); if (!list.length) synByHost.delete(host); }
    for (const [host, list] of dnsByHost) { pruneFlat(list, 5000); if (!list.length) dnsByHost.delete(host); }
    for (const [key, [last, span]] of cooldown) if (t - last > span) cooldown.delete(key);
  }

  // fire(key, alert, cooldownMs) — alert = {severity, kind, title, detail, meta}
  function fire(key, alert, cooldownMs = 7000) {
    const t = now();
    const last = cooldown.get(key);
    if (last && t - last[0] < cooldownMs) return;
    cooldown.set(key, [t, cooldownMs]);
    if (onAlert) onAlert({ ...alert, ts: Date.now() });
  }

  function inspect(p) {
    const t = now();
    if (t - lastSweep > SWEEP_MS) sweep(t);
    let flag = null;
    const raise = (level, reason) => {
      if (!flag || (flag.level !== "high" && level === "high")) flag = { level, reason };
    };

    // --- sensitive service access: a NEW connection to an admin/database
    // port. Gated on the SYN so an established SMB or SSH session doesn't
    // re-flag on every packet and pin the threat level at Critical.
    const svc = SENSITIVE[p.dport];
    if (svc && isSyn(p)) {
      raise(svc[1], `${svc[0]} access`);
      fire(`svc:${p.src_ip}:${p.dst_ip}:${p.dport}`, {
        severity: svc[1], kind: "service",
        title: `${svc[0]} access`,
        detail: `${p.src_ip} → ${p.dst_ip}:${p.dport}`,
        meta: { service: svc[0], src: p.src_ip, dst: p.dst_ip, port: p.dport, flags: p.flags },
      });
    }

    // --- port scan: one host hitting many ports with SYNs ---
    if (isSyn(p)) {
      synAll.push([t]);
      const host = p.src_ip || "?";
      let list = synByHost.get(host); if (!list) synByHost.set(host, list = []);
      list.push([t, p.dport]);
      prune(list, 4000);
      const ports = new Set(list.map((e) => e[1]));
      if (ports.size >= 8) {
        raise("high", "port scan");
        fire(`scan:${host}`, {
          severity: "high", kind: "portscan",
          title: "Port scan detected",
          detail: `${host} probed ${ports.size} ports in 4s`,
          meta: { src: host, ports: ports.size, target: p.dst_ip },
        }, 9000);
      }
      prune(synAll, 3000);
      if (synAll.length >= 40) {
        raise("high", "SYN flood");
        fire("synflood", {
          severity: "high", kind: "synflood",
          title: "SYN flood",
          detail: `${synAll.length} SYNs in 3s`,
          meta: { count: synAll.length },
        }, 9000);
      }
    }

    // --- possible data exfiltration: a large outbound stream ---
    // "semi" already means the classifier saw this flow pass 1 MB, so the
    // packet's own size is irrelevant (real packets never exceed the MTU;
    // only the simulator fakes multi-megabyte ones).
    if (p.vehicle === "semi" && isOutbound(p)) {
      raise("med", "large outbound");
      const mb = p.size > 100_000 ? +(p.size / 1e6).toFixed(1) : null;
      fire(`exfil:${p.dst_ip}`, {
        severity: "med", kind: "exfil",
        title: "Large outbound transfer",
        detail: `${mb ? mb + " MB" : "over 1 MB"} → ${p.dst_ip} (possible exfil)`,
        meta: { mb, src: p.src_ip, dst: p.dst_ip, port: p.dport },
      }, 8000);
    }

    // --- DNS volume / tunneling: keyed on the CLIENT, so the resolver's
    // replies (source port 53) count against the host that asked, not against
    // 8.8.8.8
    if (p.type === "DNS" || p.dport === 53 || p.sport === 53) {
      const host = (p.sport === 53 && p.dport !== 53 ? p.dst_ip : p.src_ip) || "?";
      let list = dnsByHost.get(host); if (!list) dnsByHost.set(host, list = []);
      list.push(t); pruneFlat(list, 5000);
      if (list.length >= 25) {
        raise("med", "DNS burst");
        fire(`dns:${host}`, {
          severity: "med", kind: "dns",
          title: "High DNS volume",
          detail: `${host}: ${list.length} lookups in 5s (possible tunneling)`,
          meta: { src: host, count: list.length, dst: p.dst_ip },
        }, 10000);
      }
    }

    // --- ICMP flood ---
    if (p.protocol === "ICMP") {
      icmp.push(t); pruneFlat(icmp, 3000);
      if (icmp.length >= 20) {
        raise("med", "ICMP flood");
        fire("icmpflood", {
          severity: "med", kind: "icmpflood",
          title: "ICMP flood",
          detail: `${icmp.length} echoes in 3s`,
          meta: { count: icmp.length, dst: p.dst_ip },
        }, 8000);
      }
    }

    // --- fragmented packet flood ---
    if (p.fragmented) {
      frags.push(t); pruneFlat(frags, 4000);
      if (frags.length >= 12) {
        raise("med", "frag flood");
        fire("fragflood", {
          severity: "med", kind: "fragflood",
          title: "Fragmented flood",
          detail: `${frags.length} fragmented packets in 4s`,
          meta: { count: frags.length, dst: p.dst_ip },
        }, 8000);
      }
    }

    return flag;
  }

  return { inspect };
}
