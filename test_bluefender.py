import json
import unittest
from demo import demo_model, site
from bluefender import BlueFender


class Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = 0
        self.events = []
        self.guard = BlueFender(site, enforce=True, model=demo_model(),
                                sink=self.events.append, clock=lambda: self.now)

    async def visit(self, path="/", peer="local"):
        messages = []

        async def send(message):
            messages.append(message)
        await self.guard({"type": "http", "client": (peer, 0), "path": path, "method": "GET",
                          "headers": [(b"x-forwarded-for", path.encode())]}, None, send)
        return messages[0]["status"]

    async def burst(self):
        for i in range(12):
            self.assertEqual(await self.visit("/private-value-" + str(i)), 404)

    async def test_containment_and_expiry(self):
        await self.burst()
        self.assertEqual(await self.visit(), 429)
        self.assertEqual(await self.visit(peer="other"), 200)
        self.assertNotIn("private-value", json.dumps(self.events))
        self.assertNotIn("local", json.dumps(self.events))
        self.now = 30
        self.assertEqual(await self.visit(), 200)
        self.now += 61
        await self.burst()
        self.assertEqual(self.events[-1]["seconds"], 60)

    async def test_shadow(self):
        self.guard.enforce = False
        await self.burst()
        self.assertEqual(self.events[-1]["action"], "would_cooldown")
        self.assertEqual(await self.visit(), 200)

    async def test_normal(self):
        for _ in range(150):
            self.assertEqual(await self.visit(), 200)
        self.assertFalse(self.events)

    async def test_model_only_reviews(self):
        for _ in range(8):
            await self.visit("/missing")
        self.assertIn("outside_baseline", self.events[0]["reasons"])
        self.assertEqual(await self.visit(), 200)

    async def test_peers(self):
        for i in range(5):
            await self.visit("/missing", str(i))
        self.assertEqual(self.events[-1]["reasons"], ["multiple_sources"])
        self.assertEqual(self.events[-1]["action"], "review")
        self.now = 601
        await self.visit("/missing", "new")
        self.assertEqual(len(self.events), 1)

    def test_slow_activity(self):
        for i in range(25):
            self.guard.observe("a", str(i), "GET", 404)
            self.now += 90
        self.assertIn("sustained_rejections", self.events[-1]["reasons"])
        self.assertEqual(self.events[-1]["action"], "review")

    def test_capacity(self):
        self.guard.capacity = 3
        for i in range(20):
            self.guard.observe(str(i), str(i), "GET", 404)
        self.assertEqual(len(self.guard.clients), 3)
        self.assertEqual(len(self.guard.routes), 3)

    def test_denials_without_model(self):
        self.guard.model = None
        for i in range(20):
            self.guard.observe("actor", "route", "POST", 403)
        self.assertEqual(self.events[-1]["action"], "cooldown")

    def test_combined_evidence(self):
        for i in range(20):
            self.guard.observe("a", str(i), "GET", 404)
            self.now += 90
        for i in range(6):
            self.guard.observe("a", str(i + 20), "GET", 404)
        self.assertEqual(self.events[-1]["action"], "cooldown")
        self.assertIn("outside_baseline", self.events[-1]["reasons"])

    def test_baseline_round_trip(self):
        import tempfile
        from pathlib import Path
        from bluefender import Baseline
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "samples.jsonl"
            path.write_text((json.dumps(dict(features=[5, 0, 0, 0, 1])) + "\n") * 500)
            model = Baseline.load(path)
            self.assertFalse(model.unusual([5, 0, 0, 0, 1]))
            self.assertTrue(model.unusual([20, 18, 12, 15, 3]))
