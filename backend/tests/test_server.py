"""Server-level tests: origin policy, request-body handling, the explain
endpoint, the batched broadcaster, and PCAP replay orchestration.
Skipped wholesale when `websockets` (a server.py import) isn't installed."""
import asyncio
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

HAVE_WEBSOCKETS = importlib.util.find_spec("websockets") is not None

if HAVE_WEBSOCKETS:
    import server


def fake_request(origin=None, host="localhost:8000", body=b""):
    """A handler instance with headers and a body but no socket behind it —
    enough to exercise the request-parsing methods directly."""
    headers = {"Host": host, "Content-Length": str(len(body))}
    if origin is not None:
        headers["Origin"] = origin
    h = server._QuietHandler.__new__(server._QuietHandler)
    h.headers = headers
    h.rfile = io.BytesIO(body)
    return h


@unittest.skipUnless(HAVE_WEBSOCKETS, "websockets not installed")
class TestOriginCheck(unittest.TestCase):
    def check(self, **kw):
        return fake_request(**kw)._origin_ok()

    def test_no_origin_is_allowed(self):
        self.assertTrue(self.check())

    def test_localhost_origins_allowed(self):
        self.assertTrue(self.check(origin="http://localhost:8000"))
        self.assertTrue(self.check(origin="http://127.0.0.1:9999"))
        self.assertTrue(self.check(origin="http://LOCALHOST:8000", host="127.0.0.1:8000"))

    def test_same_host_allowed_when_it_is_one_of_ours(self):
        with mock.patch.object(server, "ALLOWED_HOSTS", server.ALLOWED_HOSTS | {"192.168.1.5"}):
            self.assertTrue(self.check(origin="http://192.168.1.5:8000",
                                       host="192.168.1.5:8000"))

    def test_cross_site_refused(self):
        self.assertFalse(self.check(origin="http://evil.example"))
        self.assertFalse(self.check(origin="http://evil.example:8000"))

    def test_dns_rebinding_refused(self):
        # evil.example resolves to 127.0.0.1: the browser sends Origin AND
        # Host as evil.example, so "origin matches host" would let it through
        self.assertFalse(self.check(origin="http://evil.example:8000",
                                    host="evil.example:8000"))
        self.assertFalse(self.check(origin="http://localhost:8000",
                                    host="evil.example:8000"))

    def test_garbage_origin_refused(self):
        self.assertFalse(self.check(origin="null"))
        self.assertFalse(self.check(origin="http://"))

    def test_websocket_uses_the_same_policy(self):
        ws = types.SimpleNamespace(request=types.SimpleNamespace(
            headers={"Origin": "http://evil.example", "Host": "localhost:8765"}))
        self.assertFalse(server.origin_allowed(server._ws_headers(ws)))
        legacy = types.SimpleNamespace(request_headers={"Host": "localhost:8765"})
        self.assertTrue(server.origin_allowed(server._ws_headers(legacy)))


@unittest.skipUnless(HAVE_WEBSOCKETS, "websockets not installed")
class TestReadJson(unittest.TestCase):
    def read(self, body, limit=1024):
        return fake_request(body=body)._read_json(limit)

    def test_object(self):
        self.assertEqual(self.read(b'{"action": "pause"}'), {"action": "pause"})

    def test_empty_body_is_empty_object(self):
        self.assertEqual(self.read(b""), {})

    def test_non_object_rejected(self):
        # a JSON array used to reach `.get()` and crash the handler thread
        for body in (b"[]", b'"x"', b"1", b"null", b"{"):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    self.read(body)

    def test_oversized_rejected(self):
        with self.assertRaises(ValueError):
            self.read(b"{}", limit=1)


@unittest.skipUnless(HAVE_WEBSOCKETS, "websockets not installed")
class TestClaudeExplain(unittest.TestCase):
    def test_request_shape_and_text_extraction(self):
        captured = {}

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["body"] = json.loads(req.data)
            return Resp(json.dumps({"content": [
                {"type": "text", "text": "What happened: a thing.\n"},
                {"type": "tool_use", "id": "x"},
                {"type": "text", "text": "Recommended action: fix it."},
            ]}).encode())

        alert = {"title": "SMB access", "severity": "high", "kind": "service",
                 "detail": "10.0.0.1 -> 10.0.0.2:445", "meta": {"port": 445, "x": "y" * 5000}}
        with mock.patch.object(server.urllib.request, "urlopen", fake_urlopen):
            text = server._claude_explain(alert, "sk-test")
        self.assertEqual(text, "What happened: a thing.\nRecommended action: fix it.")
        self.assertEqual(captured["headers"]["x-api-key"], "sk-test")
        self.assertEqual(captured["body"]["model"], server.AI_MODEL)
        prompt = captured["body"]["messages"][0]["content"]
        self.assertIn("SMB access", prompt)
        self.assertLess(len(prompt), 2500, "browser-supplied fields must be bounded")


class _FakeWS:
    def __init__(self):
        self.sent = []

    async def send(self, msg):
        self.sent.append(msg)


@unittest.skipUnless(HAVE_WEBSOCKETS, "websockets not installed")
class TestBroadcaster(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ws = _FakeWS()
        self._clients = set(server.CLIENTS)
        server.CLIENTS.clear()
        server.CLIENTS.add(self.ws)

    async def asyncTearDown(self):
        server.CLIENTS.clear()
        server.CLIENTS.update(self._clients)

    async def test_single_packet_goes_as_is_and_bursts_batch(self):
        q: asyncio.Queue = asyncio.Queue()
        task = asyncio.create_task(server.broadcaster(q))
        try:
            await q.put('{"kind": "packet", "id": 1}')
            await asyncio.sleep(server.BATCH_S * 4)
            self.assertEqual(self.ws.sent, ['{"kind": "packet", "id": 1}'])

            for i in range(2, 6):
                await q.put(json.dumps({"kind": "packet", "id": i}))
            await asyncio.sleep(server.BATCH_S * 4)
            self.assertEqual(len(self.ws.sent), 2)
            batch = json.loads(self.ws.sent[1])
            self.assertIsInstance(batch, list)
            self.assertEqual([p["id"] for p in batch], [2, 3, 4, 5])
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task


@unittest.skipUnless(HAVE_WEBSOCKETS, "websockets not installed")
class TestRunPcapSupersede(unittest.IsolatedAsyncioTestCase):
    """Regression for the double-replay bug: a second upload must supersede the
    first — one replay at a time, and the loser must not clobber shared state."""

    def setUp(self):
        self.calls = []
        self._saved = (server.pcapreplay.count_packets, server.pcapreplay.replay,
                       dict(server.PCAP), dict(server.STATE))

        def fake_count(path):
            return 5

        async def fake_replay(path, queue, classifier, finalize, parse, ctl, gen):
            self.calls.append(("start", gen))
            while ctl.get("active") and ctl.get("gen") == gen:
                await asyncio.sleep(0.01)
            self.calls.append(("end", gen))

        server.pcapreplay.count_packets = fake_count
        server.pcapreplay.replay = fake_replay
        server.PCAP.update(active=False, paused=False, speed=1.0, sent=0,
                           total=0, name=None, done=True, gen=0)
        server.STATE.update(mode="simulated", base_mode="simulated", iface=None)

    def tearDown(self):
        server.pcapreplay.count_packets, server.pcapreplay.replay, pcap, state = self._saved
        server.PCAP.clear(); server.PCAP.update(pcap)
        server.STATE.clear(); server.STATE.update(state)

    @staticmethod
    def _tmpfile():
        fd, path = tempfile.mkstemp(prefix="packetway-test-")
        os.close(fd)
        return path

    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        server.RUNTIME.update(loop=loop, queue=asyncio.Queue(),
                              classifier=object())

    async def test_second_upload_supersedes_first(self):
        a, b = self._tmpfile(), self._tmpfile()
        t1 = asyncio.create_task(server._run_pcap(a, "a.pcap"))
        await asyncio.sleep(0.05)
        self.assertEqual(server.PCAP["name"], "a.pcap")

        t2 = asyncio.create_task(server._run_pcap(b, "b.pcap"))
        await asyncio.wait_for(t1, 2)  # the first replay must unwind promptly

        # the successor owns the shared state: still active, still in pcap mode
        self.assertTrue(server.PCAP["active"])
        self.assertFalse(server.PCAP["done"])
        self.assertEqual(server.PCAP["name"], "b.pcap")
        self.assertEqual(server.STATE["mode"], "pcap")
        self.assertFalse(os.path.exists(a), "superseded replay leaked its file")

        server._stop_pcap_sync()
        await asyncio.wait_for(t2, 2)
        self.assertFalse(server.PCAP["active"])
        self.assertTrue(server.PCAP["done"])
        self.assertEqual(server.STATE["mode"], "simulated")
        self.assertFalse(os.path.exists(b))
        # both replays ran exactly once; each ended after it started, and the
        # superseded one ended first (a brief handover overlap is allowed —
        # the old replay stops at its next tick)
        self.assertEqual(sorted(self.calls),
                         sorted([("start", 1), ("end", 1),
                                 ("start", 2), ("end", 2)]))
        self.assertLess(self.calls.index(("start", 1)), self.calls.index(("end", 1)))
        self.assertLess(self.calls.index(("start", 2)), self.calls.index(("end", 2)))
        self.assertLess(self.calls.index(("end", 1)), self.calls.index(("end", 2)))

    async def test_stop_restores_ambient_mode(self):
        path = self._tmpfile()
        t = asyncio.create_task(server._run_pcap(path, "x.pcap"))
        await asyncio.sleep(0.05)
        self.assertEqual(server.STATE["mode"], "pcap")
        server._stop_pcap_sync()
        await asyncio.wait_for(t, 2)
        self.assertEqual(server.STATE["mode"], "simulated")
        self.assertTrue(server.PCAP["done"])
        self.assertEqual(server.PCAP["total"], 5)


if __name__ == "__main__":
    unittest.main()
