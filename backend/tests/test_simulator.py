"""The simulator must emit the same schema as the live path for every vehicle."""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import simulator  # noqa: E402

REQUIRED = {"protocol", "type", "vehicle", "src_ip", "dst_ip",
            "size", "info", "lost", "latency_ms", "fragmented"}


class TestSimulatorSchema(unittest.TestCase):
    def test_every_vehicle_produces_a_valid_packet(self):
        for vehicle in simulator._KEYS:
            for _ in range(50):  # cover the random branches
                captured = {}
                simulator._make(vehicle, captured.update)
                with self.subTest(vehicle=vehicle):
                    self.assertTrue(REQUIRED <= set(captured),
                                    f"missing {REQUIRED - set(captured)}")
                    self.assertEqual(captured["vehicle"], vehicle)
                    self.assertIsInstance(captured["size"], int)
                    self.assertGreater(captured["size"], 0)
                    self.assertIsInstance(captured["latency_ms"], float)

    def test_arp_has_no_ports_or_ttl(self):
        for _ in range(20):
            captured = {}
            simulator._make("scooter", captured.update)
            self.assertIsNone(captured["sport"])
            self.assertIsNone(captured["dport"])
            self.assertIsNone(captured["ttl"])

    def test_police_is_pure_syn(self):
        for _ in range(20):
            captured = {}
            simulator._make("police", captured.update)
            self.assertEqual(captured["flags"], "S")
            self.assertEqual(captured["protocol"], "TCP")

    def test_public_hosts_are_never_private(self):
        # the frontend infers direction from address scope; a "public" host
        # inside 10/8, 127/8, 169.254/16, 172.16/12 or 192.168/16 flips it
        for _ in range(5000):
            ip = simulator._pub()
            self.assertFalse(simulator._PRIVATE.match(ip), ip)

    def test_mix_weights_cover_all_vehicles(self):
        self.assertEqual(len(simulator._KEYS), len(simulator._WEIGHTS))
        self.assertTrue(all(w > 0 for w in simulator._WEIGHTS))


if __name__ == "__main__":
    unittest.main()
