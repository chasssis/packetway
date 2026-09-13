"""Unit tests for the packet -> vehicle classifier. No external deps."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from classifier import Classifier, _guess_initial_ttl  # noqa: E402


def tcp(src="10.0.0.1", dst="93.184.216.34", sport=50000, dport=443,
        flags="PA", seq=1, payload=100, **kw):
    base = {"protocol": "TCP", "src_ip": src, "dst_ip": dst, "sport": sport,
            "dport": dport, "flags": flags, "seq": seq, "payload_len": payload,
            "fragmented": False}
    base.update(kw)
    return base


class TestClassify(unittest.TestCase):
    def setUp(self):
        self.c = Classifier()

    def test_arp_is_scooter(self):
        self.assertEqual(self.c.classify({"protocol": "ARP"}), "scooter")

    def test_fragmented_is_pickup(self):
        self.assertEqual(
            self.c.classify(tcp(fragmented=True)), "pickup")

    def test_icmp_is_wedge(self):
        self.assertEqual(self.c.classify({"protocol": "ICMP"}), "wedge")

    def test_pure_syn_is_police(self):
        self.assertEqual(self.c.classify(tcp(flags="S", payload=0)), "police")

    def test_syn_ack_is_not_police(self):
        self.assertNotEqual(self.c.classify(tcp(flags="SA", payload=0)), "police")

    def test_tcp_dns_is_taxi(self):
        self.assertEqual(self.c.classify(tcp(dport=53)), "taxi")

    def test_udp_dns_is_taxi(self):
        self.assertEqual(self.c.classify(
            {"protocol": "UDP", "sport": 50000, "dport": 53}), "taxi")

    def test_udp_mdns_is_taxi(self):
        self.assertEqual(self.c.classify(
            {"protocol": "UDP", "sport": 5353, "dport": 5353}), "taxi")

    def test_http_is_coupe(self):
        self.assertEqual(self.c.classify(tcp(dport=80)), "coupe")
        self.assertEqual(self.c.classify(tcp(dport=8443, seq=2)), "coupe")

    def test_other_tcp_is_convoy(self):
        self.assertEqual(self.c.classify(tcp(dport=5000)), "convoy")

    def test_udp_is_bike(self):
        self.assertEqual(self.c.classify(
            {"protocol": "UDP", "sport": 50000, "dport": 27015}), "bike")

    def test_unknown_protocol_is_other(self):
        # GRE/ESP/IGMP must not masquerade as UDP; the frontend has a lane for it
        self.assertEqual(self.c.classify({"protocol": "IP"}), "other")

    def test_enrich_stamps_vehicle_latency_and_dns_type(self):
        p = self.c.enrich({"protocol": "UDP", "sport": 50000, "dport": 53,
                           "type": "UDP", "ttl": 60})
        self.assertEqual(p["vehicle"], "taxi")
        self.assertEqual(p["type"], "DNS")
        self.assertEqual(p["latency_ms"], self.c.latency_proxy({"ttl": 60}))
        q = self.c.enrich(tcp(dport=80, type="HTTP"))
        self.assertEqual((q["vehicle"], q["type"]), ("coupe", "HTTP"))

    def test_retransmission_is_towtruck(self):
        first = tcp(seq=42, payload=500, dport=5000)
        again = tcp(seq=42, payload=500, dport=5000)
        self.assertEqual(self.c.classify(first), "convoy")
        self.assertEqual(self.c.classify(again), "towtruck")

    def test_retransmission_needs_payload(self):
        # bare ACKs reuse seq numbers legitimately; they must not flag
        a = tcp(seq=42, payload=0, dport=5000)
        b = tcp(seq=42, payload=0, dport=5000)
        self.c.classify(a)
        self.assertNotEqual(self.c.classify(b), "towtruck")

    def test_big_stream_becomes_semi(self):
        for i in range(3):
            v = self.c.classify(tcp(seq=i, payload=400_000, dport=5000))
        self.assertEqual(v, "semi")

    def test_flow_state_is_bounded(self):
        for i in range(5000):
            self.c.classify(tcp(sport=1000 + i, dport=5000, seq=i, payload=10))
        self.assertLessEqual(len(self.c._flow_bytes), 4096)
        self.assertLessEqual(len(self.c._seen_seq), 4096)


class TestLatencyProxy(unittest.TestCase):
    def test_initial_ttl_guess(self):
        self.assertEqual(_guess_initial_ttl(64), 64)
        self.assertEqual(_guess_initial_ttl(57), 64)
        self.assertEqual(_guess_initial_ttl(120), 128)
        self.assertEqual(_guess_initial_ttl(200), 255)

    def test_latency_grows_with_hops(self):
        c = Classifier()
        near = c.latency_proxy({"ttl": 64})    # 0 hops
        far = c.latency_proxy({"ttl": 50})     # 14 hops
        self.assertLess(near, far)

    def test_missing_ttl_gets_default(self):
        c = Classifier()
        self.assertEqual(c.latency_proxy({"ttl": None}), 8.0)


if __name__ == "__main__":
    unittest.main()
