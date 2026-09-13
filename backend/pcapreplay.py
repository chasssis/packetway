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

# Sleeps shorter than this aren't worth taking: the event loop's timer
# granularity (about 1 ms on Linux, up to 15 ms on Windows) would stretch a
# dense capture with 100 µs gaps to ten times its real duration if every packet
# slept on its own. Instead each packet has a *due* time on the wall clock and
# the loop only sleeps once it's ahead of schedule by at least this much.
MIN_SLEEP_S = 0.004

# After a pause, or on a machine too slow to keep up, don't try to "catch up"
# more than this much backlog — re-anchor and carry on at the original pace.
MAX_LAG_S = 1.0


async def replay(path, queue, classifier, finalize, parse, ctl, gen=None):
    """Read `path` packet by packet and feed the asyncio queue.

    ``ctl`` is a mutable dict the caller also holds:
        active  bool   set False to stop the replay early
        paused  bool   pause without losing position
        speed   float  playback multiplier (1.0 = original wall-clock)
        sent    int    packets enqueued so far (progress)
        total   int    total packets in the file (0 until counted)
        done    bool   set True when the replay finishes or stops
        gen     int    generation token; a new replay bumps it to supersede
                       this one (``active`` alone can't — the new replay
                       re-arms it before this coroutine runs again)

    ``gen`` is this replay's own generation; pass None to opt out of the check.
    """
    from scapy.utils import PcapReader

    loop = asyncio.get_running_loop()

    def alive():
        if not ctl.get("active"):
            return False
        return gen is None or ctl.get("gen") == gen

    reader = PcapReader(path)
    prev_t = None
    due = loop.time()      # wall-clock moment the previous packet was due
    since_yield = 0
    try:
        for pkt in reader:
            if not alive():
                break
            if ctl.get("paused"):
                # pause loop — cheap spin, releases the event loop each tick
                while ctl.get("paused") and alive():
                    await asyncio.sleep(0.1)
                if not alive():
                    break
                due = loop.time()   # resume from here; the pause isn't backlog

            # pace by the gap since the previous packet, scaled by the speed
            # control, against an accumulating schedule (see MIN_SLEEP_S)
            t = float(getattr(pkt, "time", 0) or 0)
            if prev_t is not None:
                speed = ctl.get("speed") or 1.0
                due += min(max(t - prev_t, 0.0) / speed, MAX_GAP_S)
                delay = due - loop.time()
                if delay >= MIN_SLEEP_S:
                    await asyncio.sleep(delay)
                    since_yield = 0
                elif delay < -MAX_LAG_S:
                    due = loop.time()
            prev_t = t

            base = parse(pkt)
            if base:
                msg = finalize(classifier.enrich(base))
                try:
                    queue.put_nowait(msg)
                except asyncio.QueueFull:
                    pass  # highway is saturated; drop rather than stall the replay
                ctl["sent"] = ctl.get("sent", 0) + 1

            # zero-gap runs (captures with duplicate timestamps) would
            # otherwise never yield and starve the event loop
            since_yield += 1
            if since_yield >= 50:
                since_yield = 0
                await asyncio.sleep(0)
    finally:
        reader.close()
        if gen is None or ctl.get("gen") == gen:
            ctl["done"] = True  # a superseded replay must not clobber its successor


def count_packets(path) -> int:
    """Best-effort total-packet count for a progress readout. Uses the raw
    reader, which walks record headers without dissecting a single packet, so
    even a 250 MB capture is counted in a moment. Returns 0 if the file can't
    be pre-scanned."""
    try:
        from scapy.utils import RawPcapReader   # handles pcapng too
        n = 0
        with RawPcapReader(path) as r:
            for _ in r:
                n += 1
        return n
    except Exception:
        return 0
