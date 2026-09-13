"""Replay control-flow tests: stop, pause, and — the important one — supersede
via the generation token. scapy is stubbed out so these run anywhere."""
import asyncio
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pcapreplay  # noqa: E402
from classifier import Classifier  # noqa: E402


class FakePkt:
    def __init__(self, t):
        self.time = t


class FakeReader:
    """Stands in for scapy.utils.PcapReader; yields the module-level PACKETS."""
    def __init__(self, path):
        self._pkts = list(PACKETS)

    def __iter__(self):
        return iter(self._pkts)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


PACKETS: list = []


def _install_stub():
    stub = types.ModuleType("scapy.utils")
    stub.PcapReader = FakeReader
    stub.RawPcapReader = FakeReader
    scapy_pkg = types.ModuleType("scapy")
    scapy_pkg.utils = stub
    saved = {k: sys.modules.get(k) for k in ("scapy", "scapy.utils")}
    sys.modules["scapy"] = scapy_pkg
    sys.modules["scapy.utils"] = stub
    return saved


def _restore_stub(saved):
    for k, v in saved.items():
        if v is None:
            sys.modules.pop(k, None)
        else:
            sys.modules[k] = v


def parse(pkt):
    return {"protocol": "UDP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "sport": 1000, "dport": 2000, "size": 100, "ttl": 64,
            "payload_len": 50, "fragmented": False,
            "ts": float(pkt.time)}


def finalize(base):
    return str(base)


def ctl(**over):
    d = {"active": True, "paused": False, "speed": 1.0,
         "sent": 0, "total": 0, "name": "t.pcap", "done": False, "gen": 1}
    d.update(over)
    return d


class TestReplay(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._saved = _install_stub()

    def tearDown(self):
        _restore_stub(self._saved)

    async def test_full_replay_sets_sent_and_done(self):
        global PACKETS
        PACKETS = [FakePkt(i * 0.001) for i in range(10)]
        c = ctl()
        q: asyncio.Queue = asyncio.Queue()
        await pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1)
        self.assertEqual(c["sent"], 10)
        self.assertTrue(c["done"])
        self.assertEqual(q.qsize(), 10)

    async def test_stop_via_active_flag(self):
        global PACKETS
        PACKETS = [FakePkt(i * 0.01) for i in range(200)]
        c = ctl()
        q: asyncio.Queue = asyncio.Queue()
        task = asyncio.create_task(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1))
        await asyncio.sleep(0.05)
        c["active"] = False
        await asyncio.wait_for(task, 2)
        self.assertLess(c["sent"], 200)
        self.assertTrue(c["done"])

    async def test_superseded_replay_stops_and_leaves_state_alone(self):
        # Regression: a new replay bumps `gen` and re-arms `active`; the old
        # replay must stop anyway and must NOT mark the new one done.
        global PACKETS
        PACKETS = [FakePkt(i * 0.01) for i in range(200)]
        c = ctl(gen=1)
        q: asyncio.Queue = asyncio.Queue()
        task = asyncio.create_task(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1))
        await asyncio.sleep(0.05)
        c["gen"] = 2          # a successor took over…
        c["active"] = True    # …and active stays armed for it
        await asyncio.wait_for(task, 2)
        self.assertLess(c["sent"], 200, "superseded replay kept running")
        self.assertFalse(c["done"], "superseded replay clobbered successor state")

    async def test_pause_respects_supersede(self):
        global PACKETS
        PACKETS = [FakePkt(i * 0.01) for i in range(50)]
        c = ctl(gen=1)
        q: asyncio.Queue = asyncio.Queue()
        task = asyncio.create_task(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1))
        await asyncio.sleep(0.03)
        c["paused"] = True
        await asyncio.sleep(0.05)
        sent_while_paused = c["sent"]
        await asyncio.sleep(0.05)
        self.assertEqual(c["sent"], sent_while_paused, "kept sending while paused")
        c["gen"] = 2  # supersede while paused — must unwind, not spin forever
        await asyncio.wait_for(task, 2)

    async def test_zero_gap_capture_still_yields(self):
        # identical timestamps: the loop must still complete (and not starve
        # the event loop doing it — the periodic sleep(0) covers that)
        global PACKETS
        PACKETS = [FakePkt(5.0) for _ in range(500)]
        c = ctl()
        q: asyncio.Queue = asyncio.Queue(maxsize=100)  # forces drop path too
        await asyncio.wait_for(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1), 5)
        self.assertEqual(c["sent"], 500)

    async def test_dense_capture_keeps_real_time_pace(self):
        # 400 packets 1 ms apart = 0.4 s on the wire. Sleeping per packet
        # would take several seconds on a coarse timer; the accumulated
        # schedule must land close to the original duration.
        global PACKETS
        PACKETS = [FakePkt(i * 0.001) for i in range(400)]
        c = ctl()
        q: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await asyncio.wait_for(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1), 5)
        took = loop.time() - t0
        self.assertEqual(c["sent"], 400)
        self.assertGreaterEqual(took, 0.3, "ran ahead of the capture's own timing")
        self.assertLess(took, 1.5, f"per-packet sleeps stretched 0.4 s to {took:.2f} s")

    async def test_speed_control_scales_gaps(self):
        global PACKETS
        PACKETS = [FakePkt(i * 0.05) for i in range(11)]   # 0.5 s on the wire
        c = ctl(speed=10.0)
        q: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await asyncio.wait_for(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1), 5)
        self.assertLess(loop.time() - t0, 0.3)

    async def test_long_gap_is_capped(self):
        global PACKETS
        PACKETS = [FakePkt(0.0), FakePkt(600.0)]   # ten idle minutes
        c = ctl()
        q: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await asyncio.wait_for(
            pcapreplay.replay("x", q, Classifier(), finalize, parse, c, gen=1), 10)
        self.assertLess(loop.time() - t0, pcapreplay.MAX_GAP_S + 0.5)

    def test_count_packets(self):
        global PACKETS
        PACKETS = [FakePkt(i) for i in range(7)]
        self.assertEqual(pcapreplay.count_packets("x"), 7)


if __name__ == "__main__":
    unittest.main()
