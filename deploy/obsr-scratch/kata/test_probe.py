import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import probe


class Clock:
    now = 0
    wall_offset = 1_800_000_000

    def monotonic(self):
        return self.now

    def time(self):
        return self.wall_offset + self.now

    def sleep(self, seconds):
        self.now += seconds


class NodeAPI:
    def __init__(self, clock):
        self.clock = clock
        self.reservations = {}
        self.erase_at = {}

    def call(self, method, path, expected, payload=None):
        if (method, path, expected) == ("POST", probe.ROUTE, 200):
            rid = f"{len(self.reservations):032x}"
            self.reservations[f"{path}/{rid}"] = int(payload["expiry"]) - self.clock.wall_offset
            return {"reservationID": rid}
        if method == "GET" and expected == 200:
            expiry = self.reservations[path]
            erase_at = self.erase_at.get(path)
            if erase_at is not None and self.clock.now >= max(expiry, erase_at):
                return {"status": "Erased", "evidenceRevision": None, "evidence": []}
            return {"status": "ReleasedForRun" if self.clock.now < expiry else "Revoking"}
        raise AssertionError((method, path, expected))


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        patcher = patch.object(probe, "time", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        output = TemporaryDirectory()
        self.addCleanup(output.cleanup)
        self.probe = probe.Probe.__new__(probe.Probe)
        self.probe.output = Path(output.name)
        self.probe.args = SimpleNamespace(owner="worker")
        self.probe.uid = "node"
        self.probe.digest = "sha256:" + "0" * 64
        self.probe.api = NodeAPI(self.clock)
        with patch.object(probe.secrets, "token_hex", side_effect=["1" * 32, "2" * 32]):
            self.first = self.probe.reserve(probe.GIB, 200)
            self.clock.sleep(5)
            self.second = self.probe.reserve(2 * probe.GIB, 200)
        self.attempts = [self.first, self.second]

    def test_fast_completion_waits_for_latest_reservation_cleanup(self):
        self.clock.sleep(5)
        self.probe.api.erase_at = {self.first["path"]: 150, self.second["path"]: 274}
        # Clock adjustments after reservation must not move the polling deadline.
        self.clock.wall_offset += 3600
        self.probe.collect_erased(self.attempts)
        for attempt in self.attempts:
            artifact = self.probe.output / (attempt["name"] + "-erased.json")
            self.assertEqual(json.loads(artifact.read_text()),
                             {"status": "Erased", "evidenceRevision": None, "evidence": []})

    def test_never_erased_times_out_after_bounded_cleanup(self):
        for completion in (10, 300):
            with self.subTest(completion=completion):
                self.clock.now = completion
                with self.assertRaisesRegex(RuntimeError, "node did not report Erased"):
                    self.probe.collect_erased(self.attempts)
                self.assertEqual(self.clock.now, max(completion, 275))


if __name__ == "__main__":
    unittest.main()
