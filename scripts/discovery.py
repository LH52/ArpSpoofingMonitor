"""Finds devices and what they say about themselves. Reads only announcements, never anyone's traffic."""
import ipaddress
import re
import socket
import threading
import time
import urllib.parse
import urllib.request

from scapy.all import ARP, BOOTP, DHCP, DNS, IP, UDP, Ether, conf, sendp

from scripts.inventory import SERVICES

FILTER = "arp or (udp and (port 67 or port 68 or port 5353 or port 1900))"
SWEEP_EVERY, ASK_EVERY = 120, 900
LARGEST_NETWORK = 1024   # don't sweep company-sized networks

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "Web page", 139: "Windows file sharing", 443: "Secure web page",
         445: "File sharing", 515: "Printing", 548: "Apple file sharing", 554: "Video stream", 631: "Printing", 1883: "Smart home (MQTT)",
         3306: "MySQL", 3389: "Remote Desktop", 5000: "Web app", 5432: "PostgreSQL", 5555: "Android debugging", 5900: "VNC",
         6379: "Redis", 7000: "AirPlay", 8008: "Google Cast", 8080: "Web app", 8096: "Jellyfin", 8123: "Home Assistant",
         8443: "Secure web app", 9100: "Printing", 25565: "Minecraft", 32400: "Plex"}
RISKY = {21, 23, 3306, 5432, 5555, 5900, 6379}


def find_vendor(mac):
    try:
        short, name = conf.manufdb.lookup(mac)
        return None if name.lower() == mac.lower() else name
    except Exception:
        return None


def text(value):
    return value.decode("utf-8", "ignore") if isinstance(value, bytes) else str(value)


def read_mdns(message):
    """Facts from one mDNS answer: a list of keyword arguments for Inventory.learn."""
    facts = []
    for r in [*(message.an or []), *(message.ar or [])]:
        kind, owner = getattr(r, "type", None), text(getattr(r, "rrname", b"")).rstrip(".")
        if kind == 1 and owner.endswith(".local"):
            facts.append({"name": owner[:-6], "source": "mdns"})
        elif kind == 12:
            target = text(r.rdata).rstrip(".")
            if owner == "_services._dns-sd._udp.local":
                facts.append({"service": target.removesuffix(".local")})
            elif re.fullmatch(r"_[\w-]+\._(tcp|udp)\.local", owner):
                service = owner[:-6]
                facts.append({"service": service})
                instance = target.removesuffix("." + owner)
                if service in ("_airplay._tcp", "_ipp._tcp", "_companion-link._tcp") and instance != target:
                    facts.append({"name": instance, "source": "airplay"})
        elif kind == 16:
            pairs = dict(p.split("=", 1) for p in map(text, r.rdata if isinstance(r.rdata, list) else [r.rdata]) if "=" in p)
            if "_googlecast._tcp" in owner:
                facts.append({"name": pairs.get("fn"), "source": "cast", "model": pairs.get("md")})
            else:
                facts.append({"model": pairs.get("ty") or pairs.get("model") or pairs.get("am")})
    return facts


def read_dhcp(options):
    """The name and system in a device's request for an address."""
    o = {x[0]: x[1] for x in options if isinstance(x, tuple) and len(x) > 1}
    system = text(o.get("vendor_class_id", b""))
    system = "Windows" if system.startswith("MSFT") else system.replace("android-dhcp-", "Android ") if system.startswith("android") else None
    return {"name": text(o.get("hostname", b"")) or None, "source": "dhcp", "system": system}


def read_ssdp(data):
    lines = text(data).split("\r\n")
    return {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:]) if v}


def read_description(xml):
    def tag(name):
        found = re.search(rf"<{name}>([^<]{{1,200}})</{name}>", xml)
        return found and found[1].replace("&amp;", "&").replace("&apos;", "'").replace("&quot;", '"')
    return {"name": tag("friendlyName"), "source": "upnp", "maker": tag("manufacturer"), "model": tag("modelName")}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def is_own_description(url, ip):
    """A device may only point to a page on itself, or it could make this computer open any address."""
    try:
        u = urllib.parse.urlsplit(url)
        return u.scheme == "http" and u.hostname == ip and (u.port or 80) > 0
    except ValueError:
        return False


class Discovery:
    def __init__(self, inventory, detector):
        self.inventory, self.detector = inventory, detector
        self.network = None       # (interface, ip_network, own ip, own mac)
        self.described = {}       # ip -> when its description was last read
        self.scanning = threading.Lock()

    def mac_of(self, ip):
        d = self.detector.devices.get(ip)
        return d and d["mac"]

    def alive(self, ip, mac):
        """An answer is also a sign of life, and may come before the device's first ARP packet."""
        if mac and self.mac_of(ip) == mac:
            self.inventory.seen(mac, ip)
            self.inventory.learn(mac, name=self.detector.devices[ip]["hostname"], source="dns")

    def handle(self, packet):
        """An announcement captured from the network."""
        if not (packet.haslayer(UDP) and packet.haslayer(Ether)):
            return
        mac, udp = packet[Ether].src.lower(), packet[UDP]
        if mac == self.detector.own_mac:
            return
        if packet.haslayer(IP):
            self.alive(packet[IP].src, mac)
        if packet.haslayer(DHCP):
            if packet[BOOTP].op == 1:
                self.inventory.learn(mac, **read_dhcp(packet[DHCP].options))
            elif packet.haslayer(IP):
                self.detector.dhcp_server(packet[IP].src, mac)
        elif udp.sport == 5353 and packet.haslayer(DNS) and packet[DNS].qr:
            for fact in read_mdns(packet[DNS]):
                self.inventory.learn(mac, **fact)
        elif udp.dport == 1900 and packet.haslayer(IP):
            self.ssdp(packet[IP].src, bytes(udp.payload))

    def ssdp(self, ip, data):
        headers = read_ssdp(data)
        url, now = headers.get("location"), time.monotonic()
        mac = self.mac_of(ip)
        if not (url and mac and is_own_description(url, ip)) or now - self.described.get(ip, -1e9) < 3600 or len(self.described) > 2000:
            return
        self.described[ip] = now
        threading.Thread(target=self.describe, args=(mac, url), daemon=True).start()

    def describe(self, mac, url):
        try:
            with opener.open(url, timeout=4) as r:
                self.inventory.learn(mac, **read_description(r.read(65536).decode("utf-8", "ignore")))
        except (OSError, ValueError):
            pass

    def sweep(self):
        """Asks every address on this network who has it, so quiet devices show up too."""
        iface, net, own_ip, own_mac = self.network
        if net.num_addresses > LARGEST_NETWORK:
            return
        ask = [Ether(src=own_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=own_mac, psrc=own_ip, pdst=str(ip))
               for ip in net.hosts() if str(ip) != own_ip]
        sendp(ask, iface=iface, inter=0.02, verbose=0)

    def ask(self):
        """Asks devices to announce their services."""
        own_ip = self.network[2]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(own_ip))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.bind((own_ip, 0))
            for name in ["_services._dns-sd._udp", *SERVICES]:
                question = b"".join(bytes([len(p)]) + p.encode() for p in [*name.split("."), "local"]) + b"\0\0\x0c\0\x01"
                s.sendto(b"\0\0\0\0\0\x01\0\0\0\0\0\0" + question, ("224.0.0.251", 5353))
                time.sleep(0.03)
            s.sendto(b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n',
                     ("239.255.255.250", 1900))
            end = time.monotonic() + 5
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    data, (ip, port) = s.recvfrom(9000)
                except TimeoutError:
                    break
                mac = self.mac_of(ip)
                if not mac:
                    continue
                self.alive(ip, mac)
                if port == 5353:
                    try:
                        facts = read_mdns(DNS(data))
                    except Exception:   # nonsense from the network must not stop the search
                        continue
                    for fact in facts:
                        self.inventory.learn(mac, **fact)
                elif data.startswith(b"HTTP/1.1 200"):
                    self.ssdp(ip, data)

    def run(self, network, stop):
        last_ask = None
        self.network = network
        while not stop.is_set():
            try:
                self.sweep()
                if last_ask is None or time.monotonic() - last_ask > ASK_EVERY:
                    stop.wait(3)
                    self.ask()
                    last_ask = time.monotonic()
            except Exception as e:
                print(f"Search failed: {e}", flush=True)
            stop.wait(SWEEP_EVERY)

    def check_ports(self, mac):
        """Which common services a device offers. Only on request, and only on this network."""
        ip = next((i for i, d in list(self.detector.devices.items()) if d["mac"] == mac), None)
        if not ip or not self.network or ipaddress.ip_address(ip) not in self.network[1]:
            return None
        found = []

        def attempt(port):
            try:
                with socket.create_connection((ip, port), 1.5):
                    found.append({"port": port, "name": PORTS[port], "risky": port in RISKY})
            except OSError:
                pass

        with self.scanning:
            threads = [threading.Thread(target=attempt, args=(p,)) for p in PORTS]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        found.sort(key=lambda p: p["port"])
        self.inventory.set_ports(mac, found)
        return found


def wifi_signal(iface, path="/proc/net/wireless"):
    """Signal strength in dBm (Linux only)."""
    try:
        with open(path) as f:
            for line in f:
                if line.strip().startswith(f"{iface}:"):
                    return int(float(line.split()[3]))
    except (OSError, ValueError, IndexError):
        pass
    return None
