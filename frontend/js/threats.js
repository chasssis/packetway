// Threat monitor — watches the live packet stream for suspicious / exploitable
// traffic using lightweight heuristics over rolling time windows. Runs entirely
// client-side so it works in live, simulated, and offline modes alike.
//
// inspect(packet) returns {level, reason} when THIS packet is itself suspicious
// (used to flag its vehicle in the 3D scene), or null. Distinct findings are
// also pushed to onAlert() — deduped with a cooldown so the log isn't spammed.
// Each alert carries {severity, kind, title, detail, meta, ts}; `kind` keys the
// AI/expert analysis write-up and `meta` holds the raw values for templating.

const PRIV = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
const isPrivate = (ip) => PRIV.test(ip || "");
const isOutbound = (p) => isPrivate(p.src_ip) && !isPrivate(p.dst_ip);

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

export function initThreatMonitor({ onAlert } = {}) {
  const synByHost = new Map();   // src_ip -> [[t, dport], ...]
  const dnsByHost = new Map();   // src_ip -> [t, ...]
  const icmp = [];               // [t, ...]
  const frags = [];              // [t, ...]
  const synAll = [];             // [t, ...]
  const cooldown = new Map();    // alertKey -> last fired ms

  const now = () => performance.now();
  const prune = (arr, span) => { const cut = now() - span; while (arr.length && arr[0][0] < cut) arr.shift(); };
  const pruneFlat = (arr, span) => { const cut = now() - span; while (arr.length && arr[0] < cut) arr.shift(); };

  // fire(key, alert, cooldownMs) — alert = {severity, kind, title, detail, meta}
  function fire(key, alert, cooldownMs = 7000) {
    const t = now();
    const last = cooldown.get(key);
    if (last !== undefined && t - last < cooldownMs) return;
    cooldown.set(key, t);
    if (onAlert) onAlert({ ...alert, ts: Date.now() });
  }

  function inspect(p) {
    const t = now();
    let flag = null;
    const raise = (level, reason) => {
      if (!flag || (flag.level !== "high" && level === "high")) flag = { level, reason };
    };

    // --- sensitive service access ---
    const svc = SENSITIVE[p.dport];
    if (svc && p.protocol === "TCP") {
      raise(svc[1], `${svc[0]} access`);
      fire(`svc:${p.dst_ip}:${p.dport}`, {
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

    // --- possible data exfiltration: large outbound stream ---
    if (p.vehicle === "semi" && isOutbound(p) && (p.size || 0) > 800000) {
      raise("med", "large outbound");
      fire(`exfil:${p.dst_ip}`, {
        severity: "med", kind: "exfil",
        title: "Large outbound transfer",
        detail: `${(p.size / 1e6).toFixed(1)} MB → ${p.dst_ip} (possible exfil)`,
        meta: { mb: +(p.size / 1e6).toFixed(1), src: p.src_ip, dst: p.dst_ip, port: p.dport },
      }, 8000);
    }

    // --- DNS volume / tunneling ---
    if (p.type === "DNS" || p.dport === 53 || p.sport === 53) {
      const host = p.src_ip || "?";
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
