"""What is known about each device, by MAC address. Everything a device says about itself is unverified text."""
import json
import os
import re
import threading
import time

ONLINE_FOR = 420          # seconds after the last sign of life; sleeping phones answer slowly
MAX_DEVICES, MAX_EVENTS = 1024, 500
HOURS_KEPT = 24 * 7

# Best source first: a name someone typed beats a technical one.
NAME_ORDER = ["cast", "airplay", "upnp", "mdns", "dns", "netbios", "dhcp"]

SERVICES = {   # what a device announces -> (words for people, kind of device)
    "_googlecast._tcp": ("Google Cast", "TV or speaker"), "_airplay._tcp": ("AirPlay", "Apple or AirPlay device"),
    "_raop._tcp": ("AirPlay audio", "Apple or AirPlay device"), "_ipp._tcp": ("Printing", "Printer"),
    "_ipps._tcp": ("Printing", "Printer"), "_printer._tcp": ("Printing", "Printer"),
    "_pdl-datastream._tcp": ("Printing", "Printer"), "_uscan._tcp": ("Scanning", "Printer"),
    "_scanner._tcp": ("Scanning", "Printer"), "_androidtvremote2._tcp": ("Android TV remote", "TV"),
    "_amzn-wplay._tcp": ("Fire TV", "TV"), "_roku._tcp": ("Roku", "TV"),
    "_sonos._tcp": ("Sonos", "Speaker"), "_spotify-connect._tcp": ("Spotify Connect", None),
    "_hap._tcp": ("HomeKit accessory", "Smart home device"), "_matter._tcp": ("Matter", "Smart home device"),
    "_hue._tcp": ("Philips Hue", "Smart home device"), "_esphomelib._tcp": ("ESPHome", "Smart home device"),
    "_companion-link._tcp": ("Apple Continuity", "Apple device"), "_apple-mobdev2._tcp": ("iPhone or iPad sync", "Phone or tablet"),
    "_smb._tcp": ("File sharing", "Computer"), "_afpovertcp._tcp": ("File sharing", "Computer"),
    "_ssh._tcp": ("SSH", "Computer"), "_sftp-ssh._tcp": ("SFTP", "Computer"), "_workstation._tcp": ("Linux computer", "Computer"),
    "_rdp._tcp": ("Remote Desktop", "Computer"), "_http._tcp": ("Web page", None), "_rtsp._tcp": ("Video stream", "Camera"),
    "_matterd._udp": ("Matter setup", None), "_xbmc-jsonrpc._tcp": ("Kodi", None), "_xbmc-events._udp": ("Kodi", None),
    "_nvstream._tcp": ("Game streaming", "Computer"), "_androiddebug._tcp": ("Android debugging", "Phone or tablet"),
}


def clean(text, limit=80):
    """Printable, short text only: devices can send anything."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "ignore")
    return "".join(c for c in str(text) if c.isprintable()).strip()[:limit]


class Inventory:
    def __init__(self, path=None, clock=time.time, lookup=None):
        self.path, self.clock, self.lookup = path, clock, lookup or (lambda mac: None)
        self.lock = threading.RLock()
        self.devices, self.events = {}, []
        self.online = set()
        if path and os.path.exists(path):
            try:
                with open(path) as f:
                    saved = json.load(f)
                self.devices, self.events = saved["devices"], saved["events"]
                now = self.clock()
                self.online = {m for m, d in self.devices.items() if now - d["last"] < ONLINE_FOR}
            except (ValueError, KeyError):
                os.replace(path, f"{path}.broken")

    def seen(self, mac, ip):
        mac = mac.lower()
        with self.lock:
            now = self.clock()
            d = self.devices.get(mac)
            if d is None:
                if len(self.devices) >= MAX_DEVICES:
                    del self.devices[min(self.devices, key=lambda m: self.devices[m]["last"])]
                private = bool(int(mac[:2], 16) & 2)
                d = self.devices[mac] = {
                    "vendor": None if private else self.lookup(mac), "names": {}, "model": None, "maker": None, "system": None,
                    "services": [], "ips": {}, "hours": {}, "first": now, "last": now, "nickname": None, "ports": None}
                self.event("new", mac, f"joined for the first time at {ip}")
                self.online.add(mac)
            elif mac not in self.online:
                self.online.add(mac)
                self.event("online", mac, f"came online at {ip}")
            if ip not in d["ips"]:
                if d["ips"]:
                    self.event("address", mac, f"now uses {ip}")
                d["ips"][ip] = [now, now]
                while len(d["ips"]) > 20:
                    del d["ips"][min(d["ips"], key=lambda i: d["ips"][i][1])]
            d["ips"][ip][1] = d["last"] = now
            hour = str(int(now // 3600))
            d["hours"][hour] = d["hours"].get(hour, 0) | 1 << int(now % 3600 // 300)   # one bit per 5 minutes

    def tick(self):
        """Notices who left, and forgets old hours."""
        with self.lock:
            now = self.clock()
            for mac in [m for m in self.online if now - self.devices.get(m, {"last": 0})["last"] >= ONLINE_FOR]:
                self.online.discard(mac)
                if mac in self.devices:
                    self.event("offline", mac, "went offline")
            oldest = int(now // 3600) - HOURS_KEPT
            for d in self.devices.values():
                for h in [h for h in d["hours"] if int(h) < oldest]:
                    del d["hours"][h]

    def learn(self, mac, name=None, source=None, service=None, **facts):
        """Adds what a device said. Only for devices already seen by their ARP packets."""
        with self.lock:
            d = self.devices.get(mac.lower())
            if d is None:
                return
            name = clean(name) if name else ""
            if name and name.lower() not in ("unknown", "localhost") and not re.fullmatch(r"(ip-)?\d+([-.]\d+){3}", name) \
                    and re.sub(r"[^0-9a-f]", "", name.lower()) != mac.lower().replace(":", ""):
                d["names"][source] = name
            if service:
                service = clean(service, 40).lower()
                if "._sub." not in service and service not in d["services"] and len(d["services"]) < 30:
                    d["services"].append(service)
            for key in ("model", "maker", "system"):
                if facts.get(key) and clean(facts[key]):
                    d[key] = clean(facts[key])

    def event(self, kind, mac, text):
        self.events.insert(0, {"time": self.clock(), "kind": kind, "mac": mac, "text": text})
        del self.events[MAX_EVENTS:]

    def rename(self, mac, nickname):
        with self.lock:
            d = self.devices.get(mac.lower())
            if d is None:
                return False
            d["nickname"] = clean(nickname, 40) or None
            self.save()
            return True

    def set_ports(self, mac, ports):
        with self.lock:
            if mac in self.devices:
                self.devices[mac]["ports"] = {"time": self.clock(), "open": ports}
                self.save()

    def name(self, mac):
        d = self.devices.get(mac)
        if not d:
            return None
        names = [d["names"][s] for s in NAME_ORDER if d["names"].get(s)]
        names.sort(key=lambda n: bool(re.match(r"android[-_]", n.lower())))   # made-up names such as Android_00AB12 come last
        return d["nickname"] or (names[0] if names else None)

    def kind(self, mac):
        d = self.devices[mac]
        kinds = [SERVICES[s][1] for s in d["services"] if s in SERVICES and SERVICES[s][1]]
        for best in ("Printer", "TV", "Speaker", "Camera", "Smart home device", "TV or speaker"):
            if best in kinds:
                return best
        text = " ".join(filter(None, [d["system"], d["model"], d["maker"], self.name(mac)])).lower()
        if re.search(r"\b[sa]\d\d\b", text):   # Galaxy phones name themselves like "Sam-s-S24"
            return "Phone or tablet"
        for words, kind in [(("iphone", "ipad", "android", "galaxy", "pixel"), "Phone or tablet"),
                            (("windows", "macbook", "imac", "laptop", "desktop", "linux"), "Computer"),
                            (("tv", "roku", "chromecast"), "TV"), (("playstation", "xbox", "nintendo"), "Game console"),
                            (("printer", "epson", "canon", "brother"), "Printer")]:
            if any(w in text for w in words):
                return kind
        return kinds[0] if kinds else None

    def describe(self, mac):
        with self.lock:
            d = self.devices.get(mac)
            if d is None:
                return None
            hour = int(self.clock() // 3600)
            return {
                "name": self.name(mac), "nickname": d["nickname"], "names": d["names"], "vendor": d["vendor"], "maker": d["maker"],
                "model": d["model"], "system": d["system"], "kind": self.kind(mac), "online": mac in self.online,
                # codes such as _fc9f5ed42c8a._tcp mean nothing to a person
                "services": sorted({SERVICES[s][0] if s in SERVICES else s.split(".")[0].strip("_") for s in d["services"]
                                    if not re.match(r"_[0-9a-f]{8,}\.", s)}),
                "ips": sorted(({"ip": i, "first": t[0], "last": t[1]} for i, t in d["ips"].items()), key=lambda x: -x["last"]),
                "first": d["first"], "last": d["last"], "ports": d["ports"],
                # minutes online in each of the last 48 hours, oldest first
                "activity": [bin(d["hours"].get(str(h), 0)).count("1") * 5 for h in range(hour - 47, hour + 1)],
            }

    def recent_events(self, limit=100):
        with self.lock:
            return [{**e, "name": self.name(e["mac"])} for e in self.events[:limit]]

    def save(self):
        if not self.path:
            return
        with self.lock:
            text = json.dumps({"devices": self.devices, "events": self.events})
            with open(f"{self.path}.part", "w") as f:
                f.write(text)
            os.replace(f"{self.path}.part", self.path)
