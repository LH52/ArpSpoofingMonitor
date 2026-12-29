import json
import os
import tempfile
import unittest

from scapy.all import ARP, Ether

from scripts import arp_sniffer
from scripts.detector import Detector

GW, ME, PC = "192.0.2.1", "192.0.2.2", "192.0.2.10"
ROUTER, MINE, LAPTOP, EVIL = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:10", "00:00:5e:00:53:66"


class Base(unittest.TestCase):
    def setUp(self):
        self.now, self.sent = 1000.0, []
        self.d = self.make()

    def make(self, path=None):
        d = Detector(path, self.sent.append, lambda: self.now)
        d.set_network(GW, ME, MINE)
        return d

    def kinds(self):
        return [a["kind"] for a in self.sent]


class Detection(Base):
    def test_normal_traffic_is_quiet(self):
        for _ in range(500):
            self.now += 1
            self.d.observe(GW, ROUTER, ROUTER, is_reply=True)
            self.d.observe(PC, LAPTOP, LAPTOP)
        self.assertEqual(self.sent, [])

    def test_fake_router(self):
        self.d.observe(GW, ROUTER)
        self.d.observe("192.0.2.66", EVIL)
        self.d.observe(GW, EVIL, is_reply=True)
        self.assertEqual(self.kinds(), ["gateway"])
        self.assertEqual(self.sent[0]["severity"], "critical")
        self.assertIn("192.0.2.66", self.sent[0]["message"])   # says who it is
        snap = self.d.snapshot()
        gateway = next(x for x in snap["devices"] if x["ip"] == GW)
        self.assertEqual(gateway["mac"], ROUTER)                # the impostor isn't accepted
        self.assertTrue(gateway["alert"])

    def test_a_long_attack_is_one_alert(self):
        self.d.observe(GW, ROUTER)
        for _ in range(100):
            self.now += 2
            self.d.observe(GW, EVIL, is_reply=True)
            self.d.observe(GW, ROUTER, is_reply=True)
        self.assertEqual(self.kinds().count("gateway"), 1)

    def test_alert_ends_and_can_come_back(self):
        self.d.observe(GW, ROUTER)
        self.d.observe(GW, EVIL)
        self.now += 400
        self.assertFalse(self.d.snapshot()["alerts"][0]["active"])
        self.d.observe(GW, EVIL)
        self.assertEqual(self.kinds(), ["gateway", "gateway"])

    def test_someone_uses_our_address(self):
        self.d.observe(ME, MINE)
        self.assertEqual(self.sent, [])
        self.d.observe(ME, EVIL)
        self.assertEqual(self.kinds(), ["own-address"])

    def test_address_given_to_another_device_later(self):
        self.d.observe(PC, LAPTOP)
        self.now += 3600
        self.d.observe(PC, "00:00:5e:00:53:20")
        self.assertEqual(self.sent, [])

    def test_quick_takeover_then_fight(self):
        for mac in (LAPTOP, EVIL, LAPTOP, EVIL):
            self.now += 5
            self.d.observe(PC, mac)
        self.assertIn("changed", self.kinds())
        self.assertIn("fight", self.kinds())

    def test_one_device_claims_many_addresses(self):
        for i in range(20, 26):
            self.d.observe(f"192.0.2.{i}", EVIL)
        self.assertEqual(self.kinds(), ["many-addresses"])

    def test_flood(self):
        for _ in range(60):
            self.now += 0.1
            self.d.observe(PC, EVIL, is_reply=True)
        self.assertEqual(self.kinds(), ["flood"])

    def test_forged_frame(self):
        self.d.observe(PC, LAPTOP, EVIL)
        self.assertEqual(self.kinds(), ["mismatch"])

    def test_probes_and_nonsense_are_ignored(self):
        self.d.observe("0.0.0.0", LAPTOP)
        self.d.observe(PC, "00:00:00:00:00:00")
        self.d.observe(PC, "hello")
        self.assertEqual(self.d.devices, {})

    def test_made_up_addresses_do_not_fill_memory(self):
        self.d.observe(GW, ROUTER)
        for i in range(3000):
            self.now += 1
            self.d.observe(f"10.0.{i // 250}.{i % 250}", f"02:00:00:00:{i // 256:02x}:{i % 256:02x}")
        self.assertLessEqual(len(self.d.devices), 1024)
        self.assertIn(GW, self.d.devices)


class Decisions(Base):
    def test_new_router_can_be_trusted(self):
        self.d.observe(GW, ROUTER)
        self.assertFalse(self.d.trust_gateway(EVIL))   # never seen, so not a choice
        self.d.observe(GW, EVIL)
        self.assertTrue(self.d.trust_gateway(EVIL))
        self.sent.clear()
        self.now += 1000
        self.d.observe(GW, EVIL)
        self.assertEqual(self.sent, [])
        self.d.observe(GW, ROUTER)
        self.assertEqual(self.kinds(), ["gateway"])

    def test_dismiss(self):
        self.d.observe(GW, ROUTER)
        self.d.observe(GW, EVIL)
        self.assertTrue(self.d.dismiss(self.sent[0]["id"]))
        self.assertFalse(self.d.dismiss(999))
        self.assertIsNone(self.d.snapshot()["devices"][0]["alert"])

    def test_restart_does_not_trust_the_attacker(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "state.json")
            d = self.make(path)
            d.observe(GW, ROUTER)
            d.save()
            again = self.make(path)
            again.observe(GW, EVIL)
            self.assertEqual(self.kinds(), ["gateway"])
            with open(path) as f:
                json.load(f)

    def test_broken_state_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "state.json")
            with open(path, "w") as f:
                f.write("{")
            self.assertEqual(self.make(path).devices, {})
            self.assertTrue(os.path.exists(path + ".broken"))


class Packets(Base):
    def setUp(self):
        super().setUp()
        self.old, arp_sniffer.detector = arp_sniffer.detector, self.d

    def tearDown(self):
        arp_sniffer.detector = self.old

    def test_real_packet_layout(self):
        def packet(ip, mac, op=2):
            return Ether(bytes(Ether(src=mac, dst=MINE) / ARP(op=op, psrc=ip, hwsrc=mac, pdst=ME, hwdst=MINE)))
        arp_sniffer.handle_packet(packet(GW, ROUTER))
        arp_sniffer.handle_packet(packet(GW, EVIL))
        self.assertEqual(self.kinds(), ["gateway"])

    def test_kernel_table(self):
        with tempfile.NamedTemporaryFile("w", suffix="arp") as f:
            f.write("IP address HW type Flags HW address Mask Device\n"
                    f"{GW} 0x1 0x0 00:00:00:00:00:00 * wlan0\n{PC} 0x1 0x2 {LAPTOP} * wlan0\n")
            f.flush()
            self.assertIsNone(arp_sniffer.kernel_mac(GW, "wlan0", f.name))
            self.assertEqual(arp_sniffer.kernel_mac(PC, "wlan0", f.name), LAPTOP)

    def test_windows_name(self):
        reply = b"\0" * 56 + b"\x02" + b"WORKGROUP      \x00\x80\x00" + b"MY-PC          \x00\x00\x00"
        self.assertEqual(arp_sniffer.parse_nbns(reply), "MY-PC")
        self.assertIsNone(arp_sniffer.parse_nbns(b"short"))


if __name__ == "__main__":
    unittest.main()
