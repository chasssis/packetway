// Which way is a packet going, relative to this machine?
//
// The capture doesn't tell us our own address, so direction is inferred from
// address scope: a packet from a public host to a private one is arriving,
// anything sent by a private host is leaving (LAN-to-LAN traffic counts as
// leaving — it was sent by someone on our side of the router).
const PRIV = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|f[cd][0-9a-f]{2}:|::1$)/i;

export const isPrivate = (ip) => PRIV.test(ip || "");
export const isInbound = (p) => isPrivate(p.dst_ip) && !isPrivate(p.src_ip);
export const isOutbound = (p) => isPrivate(p.src_ip) && !isPrivate(p.dst_ip);

// the far end of the conversation — the address worth reading in a feed row
export function remoteOf(p) {
  if (isInbound(p)) return p.src_ip || "?";
  return p.dst_ip || "?";
}

// SI units (decimal), the same scale the throughput panel reads in
export function human(b) {
  if (b == null) return "—";
  if (b >= 1e6) return (b / 1e6).toFixed(1) + " MB";
  if (b >= 1e3) return (b / 1e3).toFixed(1) + " kB";
  return Math.round(b) + " B";
}
