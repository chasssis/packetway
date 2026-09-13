// One lane per traffic class. Keys match backend/classifier.py, which still
// names classes after the vehicles of the original highway; the lane is what
// the viewer sees, so it's named after the protocol instead.
//
// Order is deliberate: everyday traffic on top, the odd stuff at the bottom,
// so a busy bottom half reads as "something unusual is happening".
export const LANES = [
  { key: "coupe",    name: "Web",             sub: "HTTP and HTTPS" },
  { key: "convoy",   name: "TCP data",        sub: "bulk streams" },
  { key: "semi",     name: "Large transfers", sub: "TCP over 1 MB" },
  { key: "bike",     name: "UDP",             sub: "realtime, games, VPN" },
  { key: "taxi",     name: "DNS",             sub: "name lookups" },
  { key: "wedge",    name: "ICMP",            sub: "ping and errors" },
  { key: "scooter",  name: "ARP",             sub: "who-has on the LAN" },
  { key: "towtruck", name: "Retransmits",     sub: "TCP resends" },
  { key: "pickup",   name: "Fragmented",      sub: "split IP packets" },
  { key: "police",   name: "SYN probes",      sub: "connection attempts" },
];

// anything the classifier emits that isn't listed above
export const OTHER = { key: "other", name: "Other", sub: "unclassified" };

const BY_KEY = new Map(LANES.map((l) => [l.key, l]));
export const laneFor = (key) => BY_KEY.get(key) || OTHER;
