"""Live packet capture via scapy. Degrades gracefully when unavailable.

``capability()`` decides up front whether live capture is even possible
(scapy importable, running as root/admin, at least one interface). ``start()``
runs scapy's blocking ``sniff`` in a daemon thread and hands finalized packets
to the asyncio queue the websocket broadcaster drains.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import threading


def have_scapy() -> bool:
    """True when scapy is importable (needed for live capture and PCAP replay)."""
    return importlib.util.find_spec("scapy") is not None


def _is_admin() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def capability() -> tuple[bool, str]:
    """Return (can_capture, human_reason)."""
    if os.environ.get("PW_SIMULATE"):
        return False, "forced simulation (PW_SIMULATE set)"
    try:
        from scapy.all import get_if_list
    except Exception as exc:
        return False, f"scapy unavailable ({exc.__class__.__name__})"
    if not _is_admin():
        return False, "live capture needs root/admin"
    try:
        ifaces = get_if_list()
    except Exception as exc:
        return False, f"no capture interfaces ({exc.__class__.__name__})"
    if not ifaces:
        return False, "no capture interfaces found"
    return True, "live capture ready"


def _parse(pkt) -> dict | None:
    from scapy.layers.l2 import ARP
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import (IPv6, IPv6ExtHdrFragment,
                                    ICMPv6EchoRequest, ICMPv6EchoReply)

    base = {
        "size": len(pkt),
        "ts": float(pkt.time) if hasattr(pkt, "time") else None,
        "src_ip": None, "dst_ip": None, "sport": None, "dport": None,
        "ttl": None, "flags": None, "seq": None, "payload_len": 0,
        "fragmented": False, "protocol": None, "type": None, "info": "",
    }

    if ARP in pkt:
        a = pkt[ARP]
        base.update(protocol="ARP", type="ARP", src_ip=a.psrc, dst_ip=a.pdst,
                    info=f"who-has {a.pdst} tell {a.psrc}")
        return base

    # v4 and v6 share the transport-layer handling below; on modern networks
    # a large share of real traffic is IPv6, and dropping it left the highway
    # half-empty in live mode
    if IP in pkt:
        ip = pkt[IP]
        base["src_ip"], base["dst_ip"], base["ttl"] = ip.src, ip.dst, int(ip.ttl)
        # MF flag set, or a non-zero fragment offset == this is a fragment.
        base["fragmented"] = bool(int(ip.flags) & 1) or int(ip.frag) > 0
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        base["src_ip"], base["dst_ip"], base["ttl"] = ip.src, ip.dst, int(ip.hlim)
        base["fragmented"] = IPv6ExtHdrFragment in pkt
    else:
        return None

    if TCP in pkt:
        t = pkt[TCP]
        base.update(protocol="TCP", type="TCP",
                    sport=int(t.sport), dport=int(t.dport),
                    flags=str(t.flags), seq=int(t.seq),
                    payload_len=len(t.payload))
        if t.dport in (80, 8080) or t.sport in (80, 8080):
            base["type"] = "HTTP"
        elif t.dport in (443, 8443) or t.sport in (443, 8443):
            base["type"] = "HTTPS"
        base["info"] = f"{base['src_ip']}:{t.sport} -> {base['dst_ip']}:{t.dport} [{t.flags}]"
        return base

    if UDP in pkt:
        u = pkt[UDP]
        base.update(protocol="UDP", sport=int(u.sport), dport=int(u.dport),
                    payload_len=len(u.payload))
        base["type"] = "DNS" if 53 in (u.sport, u.dport) else "UDP"
        base["info"] = f"{base['src_ip']}:{u.sport} -> {base['dst_ip']}:{u.dport}"
        return base

    if ICMP in pkt or ICMPv6EchoRequest in pkt or ICMPv6EchoReply in pkt:
        base.update(protocol="ICMP", type="ICMP",
                    info=f"{base['src_ip']} -> {base['dst_ip']}")
        return base

    base.update(protocol="IP", type="IP",
                info=f"{base['src_ip']} -> {base['dst_ip']}")
    return base


_IFACES_TTL_S = 30.0
_ifaces_cache: dict = {"t": 0.0, "v": []}


def interfaces() -> list[str]:
    """List capture interfaces (for the UI / PW_IFACE hints). Empty on failure.
    Cached: /api/state is polled and the scapy lookup isn't free."""
    import time
    now = time.monotonic()
    if now - _ifaces_cache["t"] < _IFACES_TTL_S:
        return _ifaces_cache["v"]
    try:
        from scapy.all import get_if_list
        v = list(get_if_list())
    except Exception:
        v = []
    _ifaces_cache.update(t=now, v=v)
    return v


def make_handler(loop, queue, classifier, finalize, gate=None, parse=None):
    """Build the per-packet callback ``start()`` hands to scapy.

    The callback must never raise: scapy treats an exception from the
    callback as a dead capture socket, closes it, and ``sniff()`` returns —
    which would flip the whole server into simulated traffic because one
    odd packet didn't dissect. Anything that goes wrong is logged (rate
    limited) and the packet is skipped.
    """
    parse = parse or _parse
    errors = 0

    def enqueue(msg):
        # non-blocking: on a flooded wire, drop rather than pile up futures
        try:
            queue.put_nowait(msg)
        except Exception:
            pass

    def on_pkt(pkt):
        nonlocal errors
        if gate is not None and not gate():
            return
        try:
            base = parse(pkt)
            if not base:
                return
            msg = finalize(classifier.enrich(base))
        except Exception as exc:
            errors += 1
            if errors <= 5 or errors % 1000 == 0:
                print(f"[capture] skipped a packet ({exc.__class__.__name__}: {exc})",
                      file=sys.stderr)
            return
        try:
            loop.call_soon_threadsafe(enqueue, msg)
        except RuntimeError:
            pass  # loop shut down

    return on_pkt


def start(loop, queue, classifier, finalize, iface=None, on_fail=None,
          gate=None, promisc=True):
    """Sniff in a daemon thread; push finalized JSON onto the asyncio queue.

    ``on_fail`` is invoked (from the capture thread) if sniffing dies after a
    successful start — the server uses it to fall back to simulated traffic
    instead of leaving the highway silently empty. ``gate`` (optional) gates
    emission so a PCAP replay can take over. ``promisc`` enables promiscuous
    mode, required to see other devices' traffic on a mirror/monitor port.
    """
    from scapy.all import sniff

    on_pkt = make_handler(loop, queue, classifier, finalize, gate=gate)

    def run():
        try:
            sniff(prn=on_pkt, store=False, iface=iface, promisc=promisc)
            # sniff() returning at all means the capture stopped
            print("[capture] live sniff ended", file=sys.stderr)
        except Exception as exc:
            print(f"[capture] live sniff failed: {exc}", file=sys.stderr)
        if on_fail:
            try:
                on_fail()
            except Exception:
                pass

    thread = threading.Thread(target=run, daemon=True, name="packetway-capture")
    thread.start()
    return thread
