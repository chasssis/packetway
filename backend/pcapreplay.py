"""Replay a captured .pcap / .pcapng file through the same classify + finalize
pipeline the live and simulated sources use, so a saved capture drives the
highway exactly like real traffic.

The replay honors the original inter-packet timing (scaled by ``ctl["speed"]``)
so bursts and quiet stretches look the way they did on the wire. A shared
``ctl`` dict lets the HTTP control endpoints pause, resume, re-speed, or stop a
replay while it's running.
"""
from __future__ import annotations

import asyncio

# A single stall between packets is capped so a capture with a multi-minute gap
# (an idle overnight trace) doesn't freeze the highway.
MAX_GAP_S = 2.0


async def replay(path, queue, classifier, finalize, parse, ctl):
    """Read `path` packet by packet and feed the asyncio queue.

    ``ctl`` is a mutable dict the caller also holds:
        active  bool   set False to stop the replay early
        paused  bool   pause without losing position
        speed   float  playback multiplier (1.0 = original wall-clock)
        sent    int    packets enqueued so far (progress)
        total   int    total packets in the file (0 until counted)
        done    bool   set True when the replay finishes or stops
    """
    from scapy.utils import PcapReader

    reader = PcapReader(path)
    prev_t = None
    try:
        for pkt in reader:
            if not ctl.get("active"):
                break
            # pause loop — cheap spin, releases the event loop each tick
            while ctl.get("paused") and ctl.get("active"):
                await asyncio.sleep(0.1)
            if not ctl.get("active"):
                break

            base = parse(pkt)
            if base:
                vehicle = classifier.classify(base)
                if vehicle == "taxi":
                    base["type"] = "DNS"
                base["vehicle"] = vehicle
                base["latency_ms"] = classifier.latency_proxy(base)
                msg = finalize(base)
                try:
                    queue.put_nowait(msg)
                except asyncio.QueueFull:
                    pass  # highway is saturated; drop rather than stall the replay
                ctl["sent"] = ctl.get("sent", 0) + 1

            # pace by the gap to the next packet, scaled by the speed control
            t = float(getattr(pkt, "time", 0) or 0)
            if prev_t is not None:
                speed = ctl.get("speed") or 1.0
                gap = (t - prev_t) / speed
                if gap > 0:
                    await asyncio.sleep(min(gap, MAX_GAP_S))
            prev_t = t
    finally:
        reader.close()
        ctl["done"] = True


def count_packets(path) -> int:
    """Best-effort total-packet count for a progress readout (streams, no full
    load into memory). Returns 0 if the file can't be pre-scanned."""
    try:
        from scapy.utils import PcapReader
        n = 0
        with PcapReader(path) as r:
            for _ in r:
                n += 1
        return n
    except Exception:
        return 0
