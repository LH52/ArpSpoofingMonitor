import json
import os
import tempfile
import unittest

from scripts import summary
from scripts.detector import Detector
from scripts.inventory import Inventory

GW, ROUTER, MINE, TV, BAD = "192.0.2.1", "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:10", "00:00:5e:00:53:99"


class SummaryTest(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000.0
        self.clock = lambda: self.now
        self.inv = Inventory(clock=self.clock, lookup=lambda m: "Example Inc.")
        self.det = Detector(clock=self.clock)
        self.det.set_network(GW, "192.0.2.2", MINE)

    def build(self):
        return summary.build(self.det, self.inv, self.clock)

    def test_new_device_waits_for_its_name(self):
        self.inv.seen(TV, "192.0.2.10")
        self.assertEqual(self.build()["news"], [])
        self.assertEqual(self.build()["names"], {"192.0.2.10": "Example Inc. device"})
        self.inv.learn(TV, "Living room", "cast")
        self.now += 120
        news = self.build()["news"]
        self.assertEqual([(n["level"], n["title"]) for n in news], [("yellow", "New device on your network: Living room")])
        self.assertEqual(news, self.build()["news"])   # the same id every time
        self.now += 8 * 86400
        self.assertEqual(self.build()["news"], [])

    def test_spoofing(self):
        self.det.observe(GW, ROUTER)
        self.det.observe(GW, BAD)
        news = self.build()["news"]
        self.assertEqual([(n["level"], n["title"]) for n in news], [("red", "Someone may be spoofing your network")])
        self.det.dismiss(1)
        self.assertEqual(self.build()["news"], [])

    def test_moved_address_is_only_a_note(self):
        self.det.observe("192.0.2.10", TV)
        self.det.observe("192.0.2.10", BAD)
        self.assertEqual([n["level"] for n in self.build()["news"]], ["note"])

    def test_counts(self):
        self.inv.seen(TV, "192.0.2.10")
        self.now += 3600
        self.inv.seen(BAD, "192.0.2.10")
        self.inv.tick()
        s = self.build()
        self.assertEqual((s["known"], len(s["online"]), s["new_this_week"], s["hours"][-2:], len(s["hours"])), (2, 1, 2, [1, 1], 24))
        self.assertEqual(len(s["names"]), 1)   # the address belongs to whoever used it last

    def test_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "summary.json")
            summary.write(path, self.det, self.inv, self.clock)
            with open(path) as f:
                self.assertEqual(json.load(f)["known"], 0)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
