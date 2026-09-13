"""Packet -> vehicle classification and enrichment.

Single source of truth for turning a parsed packet into the vehicle the
frontend renders. Live capture feeds raw scapy-derived dicts through
``Classifier.classify``; the simulator already knows its vehicle but reuses
the same field names so both paths produce one schema.

Vehicle mapping:
    ARP                          -> scooter   (delivery run, never leaves the block)
    fragmented IP                -> pickup    (loose cargo, sheds pieces)
    ICMP                         -> wedge     (the wedge supercar; rare, deliberate)
    TCP retransmission           -> towtruck  (hauls the same payload back)
    TCP SYN (no ACK)             -> police    (interceptor sweeping ports)
    DNS (port 53)                -> taxi      (knows every address in town)
    TCP stream cumulative >1MB   -> semi      (18-wheeler, slow and massive)
    HTTP/HTTPS                   -> coupe     (outrun coupe; sleek, common)
    other TCP with payload       -> convoy    (van convoy, tight formation)
    UDP                          -> bike      (motorcycle weaving lanes)
    anything else (GRE, ESP, ...) -> other    (the frontend's "Other" lane)
"""
from __future__ import annotations

from collections import defaultdict, deque

HTTP_PORTS = {80, 443, 8080, 8443, 8000, 3000}
DNS_PORTS = {53, 5353}

# Common initial TTLs by OS; used to estimate hop count for a latency proxy.
_TTL_BASES = (64, 128, 255)


def _guess_initial_ttl(ttl: int) -> int:
    for base in _TTL_BASES:
        if ttl <= base:
            return base
    return 255


class Classifier:
    def __init__(self):
        # Per-flow state, bounded so long captures don't leak memory.
        self._seen_seq = defaultdict(lambda: deque(maxlen=64))
        self._flow_bytes = defaultdict(int)
        self._flow_order = deque(maxlen=4096)

    def _flow_key(self, pkt):
        return (pkt.get("src_ip"), pkt.get("dst_ip"),
                pkt.get("sport"), pkt.get("dport"), pkt.get("protocol"))

    def _track_flow(self, key, payload_len):
        if key not in self._flow_bytes and self._flow_order.maxlen:
            if len(self._flow_order) == self._flow_order.maxlen:
                old = self._flow_order.popleft()
                self._flow_bytes.pop(old, None)
                self._seen_seq.pop(old, None)
            self._flow_order.append(key)
        self._flow_bytes[key] += payload_len
        return self._flow_bytes[key]

    def classify(self, base: dict) -> str:
        proto = base.get("protocol")
        if proto == "ARP":
            return "scooter"
        if base.get("fragmented"):
            return "pickup"
        if proto == "ICMP":
            return "wedge"

        sport, dport = base.get("sport"), base.get("dport")
        is_dns = (sport in DNS_PORTS) or (dport in DNS_PORTS)

        if proto == "TCP":
            key = self._flow_key(base)
            flags = base.get("flags") or ""
            payload = base.get("payload_len", 0)

            retrans = False
            seq = base.get("seq")
            if payload > 0 and seq is not None:
                seqs = self._seen_seq[key]
                if seq in seqs:
                    retrans = True
                else:
                    seqs.append(seq)
            total = self._track_flow(key, payload)

            if retrans:
                return "towtruck"
            if "S" in flags and "A" not in flags:
                return "police"
            if is_dns:
                return "taxi"
            if total > 1_000_000:
                return "semi"
            if (dport in HTTP_PORTS) or (sport in HTTP_PORTS):
                return "coupe"
            return "convoy"

        if proto == "UDP":
            if is_dns:
                return "taxi"
            return "bike"

        # GRE, ESP, IGMP, IPv6 neighbour discovery, ... — not UDP, so don't
        # dress it up as UDP; the frontend keeps a lane for exactly this
        return "other"

    def enrich(self, base: dict) -> dict:
        """Classify a parsed packet and stamp the fields the frontend reads.
        The one place live capture and PCAP replay share, so the two paths
        can't drift apart."""
        vehicle = self.classify(base)
        if vehicle == "taxi":
            base["type"] = "DNS"
        base["vehicle"] = vehicle
        base["latency_ms"] = self.latency_proxy(base)
        return base

    def latency_proxy(self, base: dict) -> float:
        """A visual stand-in for latency derived from how many hops the TTL implies."""
        ttl = base.get("ttl")
        if not ttl:
            return 8.0
        hops = max(0, _guess_initial_ttl(ttl) - ttl)
        return round(2.0 + hops * 1.5, 1)
