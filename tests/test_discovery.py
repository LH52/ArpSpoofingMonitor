import os
import tempfile
import unittest

from scapy.all import BOOTP, DHCP, DNS, IP, UDP, Ether
from scapy.layers.dns import DNSRR

from scripts import discovery
from scripts.detector import Detector
from scripts.discovery import Discovery, is_own_description, read_description, read_dhcp, read_mdns
from scripts.inventory import Inventory

GW, PC = "192.0.2.1", "192.0.2.10"
ROUTER, MINE, LAPTOP = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:10"


class Base(unittest.TestCase):
    def setUp(self):
        self.now, self.sent = 1_800_000_000.0, []
        self.inv = Inventory(clock=lambda: self.now, lookup=lambda m: "Example Inc.")
        self.det = Detector(on_alert=self.sent.append, clock=lambda: self.now)
        self.det.set_network(GW, "192.0.2.2", MINE)
        self.disc = Discovery(self.inv, self.det)

    def kinds(self):
        return [e["kind"] for e in self.inv.events]


class InventoryTest(Base):
    def test_life_of_a_device(self):
        self.inv.seen(LAPTOP, PC)
        self.now += 60
        self.inv.seen(LAPTOP, "192.0.2.11")
        self.inv.tick()
        self.assertTrue(self.inv.describe(LAPTOP)["online"])
        self.now += 500
        self.inv.tick()
        self.inv.tick()
        self.assertFalse(self.inv.describe(LAPTOP)["online"])
        self.inv.seen(LAPTOP, PC)
        self.assertEqual(self.kinds(), ["online", "offline", "address", "new"])
        self.assertEqual(len(self.inv.describe(LAPTOP)["ips"]), 2)

    def test_activity(self):
        for _ in range(12):
            self.inv.seen(LAPTOP, PC)
            self.now += 300
        self.now -= 300
        self.assertEqual(self.inv.describe(LAPTOP)["activity"][-1], 60)
        self.now += 8 * 86400
        self.inv.tick()
        self.assertEqual(self.inv.devices[LAPTOP]["hours"], {})

    def test_best_name_wins(self):
        self.inv.seen(LAPTOP, PC)
        self.inv.learn(LAPTOP, name="pc.home", source="dns")
        self.inv.learn(LAPTOP, name="Living room", source="cast")
        self.inv.learn(LAPTOP, name="Unknown", source="cast")
        self.assertEqual(self.inv.name(LAPTOP), "Living room")
        self.inv.rename(LAPTOP, " My TV ")
        self.assertEqual(self.inv.name(LAPTOP), "My TV")
        self.assertFalse(self.inv.rename("00:00:00:00:00:09", "x"))

    def test_random_addresses_have_no_maker(self):
        self.inv.seen("7e:00:00:00:00:01", PC)
        self.assertIsNone(self.inv.describe("7e:00:00:00:00:01")["vendor"])

    def test_text_is_cleaned_and_strangers_ignored(self):
        self.inv.learn(LAPTOP, name="ghost", source="mdns")
        self.assertEqual(self.inv.devices, {})
        self.inv.seen(LAPTOP, PC)
        self.inv.learn(LAPTOP, name="a\x1b[31m\n" + "b" * 500, source="mdns")
        self.assertEqual(len(self.inv.name(LAPTOP)), 80)
        self.assertNotIn("\x1b", self.inv.name(LAPTOP))

    def test_saved_and_loaded(self):
        with tempfile.TemporaryDirectory() as folder:
            self.inv.path = os.path.join(folder, "d.json")
            self.inv.seen(LAPTOP, PC)
            self.inv.save()
            again = Inventory(self.inv.path, clock=lambda: self.now)
            again.seen(LAPTOP, PC)
            self.assertEqual(len(again.events), 1)   # a restart isn't "came online"


class Announcements(Base):
    def test_cast(self):
        raw = bytes(DNS(qr=1, an=[DNSRR(rrname="_googlecast._tcp.local", type="PTR", rdata="x._googlecast._tcp.local"),
                                  DNSRR(rrname="x._googlecast._tcp.local", type="TXT", rdata=[b"fn=Kitchen", b"md=Nest Hub"])],
                        ar=[DNSRR(rrname="abc.local", type="A", rdata=PC)]))
        self.inv.seen(LAPTOP, PC)
        self.disc.handle(Ether(bytes(Ether(src=LAPTOP) / IP(src=PC, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / raw)))
        d = self.inv.describe(LAPTOP)
        self.assertEqual((d["name"], d["model"], d["services"], d["kind"]), ("Kitchen", "Nest Hub", ["Google Cast"], "TV or speaker"))

    def test_empty_answer(self):
        self.assertEqual(read_mdns(DNS(bytes(DNS(qr=1, qd=[])))), [])

    def test_dhcp(self):
        self.assertEqual(read_dhcp([("hostname", b"Pixel-9"), ("vendor_class_id", b"android-dhcp-16"), "end"]),
                         {"name": "Pixel-9", "source": "dhcp", "system": "Android 16"})

    def test_second_dhcp_server(self):
        def offer(ip, mac):
            self.disc.handle(Ether(bytes(Ether(src=mac) / IP(src=ip) / UDP(sport=67, dport=68) / BOOTP(op=2) / DHCP(options=[("message-type", "offer"), "end"]))))
        self.det.observe(GW, ROUTER)
        offer(GW, ROUTER)
        self.assertEqual(self.sent, [])
        offer(PC, LAPTOP)
        self.assertEqual([a["kind"] for a in self.sent], ["dhcp"])

    def test_description(self):
        d = read_description("<root><friendlyName>TV &amp; co</friendlyName><manufacturer>Acme</manufacturer><modelName>X1</modelName></root>")
        self.assertEqual((d["name"], d["maker"], d["model"]), ("TV & co", "Acme", "X1"))

    def test_only_its_own_page_is_opened(self):
        self.assertTrue(is_own_description(f"http://{PC}:8008/d.xml", PC))
        for bad in ["http://127.0.0.1/", "http://192.0.2.1/", f"https://{PC}/", "file:///etc/passwd", f"http://{PC}@evil.example/", "http://[", f"http://{PC}:99999/"]:
            self.assertFalse(is_own_description(bad, PC), bad)

    def test_ports_only_on_this_network(self):
        self.assertIsNone(self.disc.check_ports(LAPTOP))

    def test_signal(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("head\nhead\n wlan0: 0000   60.  -50.  -256 0 0\n")
            f.flush()
            self.assertEqual(discovery.wifi_signal("wlan0", f.name), -50)
            self.assertIsNone(discovery.wifi_signal("eth0", f.name))


class PlainWordsTest(unittest.TestCase):
    def test_addresses_and_codes_are_not_shown_as_names(self):
        inv = Inventory()
        inv.seen("4c:60:ad:00:00:01", "192.0.2.9")
        inv.learn("4c:60:ad:00:00:01", name="192-0-2-9", source="mdns")
        inv.learn("4c:60:ad:00:00:01", name="4C60AD000001", source="mdns")
        for service in ("_t35._sub._matterd._udp", "_fc9f5ed42c8a._tcp", "_amzn-wplay._tcp"):
            inv.learn("4c:60:ad:00:00:01", service=service)
        info = inv.describe("4c:60:ad:00:00:01")
        self.assertIsNone(info["name"])
        inv.learn("4c:60:ad:00:00:01", name="Android_00AB12", source="mdns")
        inv.learn("4c:60:ad:00:00:01", name="Sam-s-S24", source="dns")
        self.assertEqual(inv.name("4c:60:ad:00:00:01"), "Sam-s-S24")
        self.assertEqual(info["services"], ["Fire TV"])
        self.assertEqual(info["kind"], "TV")

if __name__ == "__main__":
    unittest.main()
