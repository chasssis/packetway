"""Capture-side tests. The callback's error handling needs no scapy; the
parser tests run only when scapy is installed."""
import asyncio
import contextlib
import importlib.util
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import capture  # noqa: E402
from classifier import Classifier  # noqa: E402

HAVE_SCAPY = importlib.util.find_spec("scapy") is not None


class TestHandler(unittest.IsolatedAsyncioTestCase):
    """One packet the parser can't digest must be skipped, never raised:
    scapy answers an exception from the callback by closing the capture
    socket, after which sniff() returns and the server falls back to
    simulated traffic for good."""

    async def test_parser_exception_is_swallowed(self):
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue()
        calls = []

        def parse(pkt):
            calls.append(pkt)
            if pkt == "bad":
                raise ValueError("undissectable")
            return {"protocol": "ICMP", "src_ip": "1.1.1.1", "dst_ip": "10.0.0.2", "ttl": 60}

        on_pkt = capture.make_handler(loop, q, Classifier(), lambda b: b["vehicle"], parse=parse)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            on_pkt("good")
            on_pkt("bad")          # must not raise
            on_pkt("good")
        self.assertIn("skipped a packet", err.getvalue())
        await asyncio.sleep(0)  # let call_soon_threadsafe callbacks run
        self.assertEqual(calls, ["good", "bad", "good"])
        self.assertEqual([q.get_nowait(), q.get_nowait()], ["wedge", "wedge"])
        self.assertTrue(q.empty())

    async def test_gate_blocks_emission(self):
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue()
        on_pkt = capture.make_handler(loop, q, Classifier(), lambda b: "x",
                                      gate=lambda: False,
                                      parse=lambda p: {"protocol": "ARP"})
        on_pkt("p")
        await asyncio.sleep(0)
        self.assertTrue(q.empty())


@unittest.skipUnless(HAVE_SCAPY, "scapy not installed")
class TestParse(unittest.TestCase):
    def test_tcp_https(self):
        from scapy.all import Ether, IP, TCP, Raw
        pkt = Ether() / IP(src="192.168.1.2", dst="93.184.216.34", ttl=64) / \
            TCP(sport=51000, dport=443, flags="PA", seq=7) / Raw(b"x" * 20)
        b = capture._parse(pkt)
        self.assertEqual((b["protocol"], b["type"]), ("TCP", "HTTPS"))
        self.assertEqual((b["sport"], b["dport"], b["seq"]), (51000, 443, 7))
        self.assertEqual(b["payload_len"], 20)
        self.assertEqual(b["ttl"], 64)
        self.assertFalse(b["fragmented"])

    def test_udp_dns_and_arp(self):
        from scapy.all import Ether, IP, UDP, ARP
        b = capture._parse(Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=40000, dport=53))
        self.assertEqual((b["protocol"], b["type"]), ("UDP", "DNS"))
        a = capture._parse(Ether() / ARP(psrc="10.0.0.5", pdst="10.0.0.1"))
        self.assertEqual(a["protocol"], "ARP")
        self.assertEqual((a["src_ip"], a["dst_ip"]), ("10.0.0.5", "10.0.0.1"))

    def test_ipv4_fragment_and_ipv6(self):
        from scapy.all import Ether, IP, IPv6, TCP, ICMP
        frag = capture._parse(Ether() / IP(src="10.0.0.5", dst="10.0.0.6", flags="MF") / ICMP())
        self.assertTrue(frag["fragmented"])
        self.assertEqual(frag["protocol"], "ICMP")
        v6 = capture._parse(Ether() / IPv6(src="fe80::1", dst="2606:4700::1", hlim=64) / TCP(dport=80))
        self.assertEqual((v6["protocol"], v6["type"], v6["ttl"]), ("TCP", "HTTP", 64))

    def test_non_ip_is_dropped(self):
        from scapy.all import Ether, Raw
        self.assertIsNone(capture._parse(Ether() / Raw(b"\x00" * 10)))


if __name__ == "__main__":
    unittest.main()
