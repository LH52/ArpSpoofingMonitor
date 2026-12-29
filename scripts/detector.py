"""Decides what counts as ARP spoofing. No network code here, so it can be tested without a network."""
import json
import os
import re
import threading
import time
from collections import defaultdict, deque

MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
MOVED_AFTER = 600        # an address silent this long was probably handed to another device by the router
ACTIVE_FOR = 300         # an alert stays active this long after it was last seen
FLAP_WINDOW, FLAPS = 300, 3
MANY_WINDOW, MANY_IPS = 300, 5
FLOOD_WINDOW, FLOOD_REPLIES = 10, 40
KEEP_ALERTS = 200
KEEP_DEVICES = 1024      # a flood of made-up addresses must not fill the memory


def is_private_mac(mac):
    """Phones make up a random address for each network; those have this bit set."""
    return bool(int(mac[:2], 16) & 2)


class Detector:
    def __init__(self, state_file=None, on_alert=None, clock=time.time):
        self.state_file, self.on_alert, self.clock = state_file, on_alert, clock
        self.lock = threading.RLock()
        self.gateway_ip = self.own_ip = self.own_mac = None
        self.trusted = {}    # gateway ip -> the MAC address it is known to have
        self.devices = {}
        self.alerts = []
        self.next_id = 1
        self.changes = defaultdict(deque)   # ip -> times its MAC changed
        self.claims = defaultdict(dict)     # mac -> {ip: last time}
        self.replies = defaultdict(deque)   # mac -> times of replies
        self._load()

    def set_network(self, gateway_ip, own_ip, own_mac):
        with self.lock:
            self.gateway_ip, self.own_ip = gateway_ip, own_ip
            self.own_mac = own_mac.lower() if own_mac else None
            for ip, d in self.devices.items():
                d["is_gateway"] = ip == gateway_ip

    def observe(self, ip, mac, frame_mac=None, is_reply=False, count=True):
        """One claim that `ip` is at `mac`. Returns True if the device is new."""
        mac, frame_mac = mac.lower(), (frame_mac or mac).lower()
        if ip in ("0.0.0.0", "255.255.255.255") or not MAC.match(mac) or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return False
        with self.lock:
            now = self.clock()
            if ip == self.own_ip:
                if mac != self.own_mac:
                    self._alert("own-address", "critical", ip, mac, self.own_mac, "is pretending to be this computer")
                return False
            if mac == self.own_mac:
                return False
            if frame_mac != mac:
                self._alert("mismatch", "warning", ip, frame_mac, mac,
                            f"sent a packet that claims to come from {mac}")
            if ip == self.gateway_ip:
                self._check_gateway(ip, mac)
            if count:
                self._check_volume(ip, mac, is_reply, now)
            return self._track(ip, mac, now, count)

    def _check_gateway(self, ip, mac):
        # The first address seen is trusted. After that only the user can change it.
        trusted = self.trusted.setdefault(ip, mac)
        if mac != trusted:
            self._alert("gateway", "critical", ip, mac, trusted,
                        "is pretending to be the router. It may be able to read this network's traffic")

    def dhcp_server(self, ip, mac):
        """Someone handed out network settings. That should be the router, or the one server seen before."""
        with self.lock:
            if not self.gateway_ip or mac == self.own_mac or ip == self.gateway_ip or mac == self.trusted.get(self.gateway_ip):
                return
            self._alert("dhcp", "warning", ip, mac, None, "is handing out network settings, which is normally the router's job")

    def _check_volume(self, ip, mac, is_reply, now):
        if mac == self.trusted.get(self.gateway_ip):
            return   # routers may answer for other addresses
        if mac not in self.claims and len(self.claims) >= KEEP_DEVICES:
            self.claims.clear()
            self.replies.clear()
        claims = self.claims[mac]
        claims[ip] = now
        for old in [i for i, t in claims.items() if now - t > MANY_WINDOW]:
            del claims[old]
        if len(claims) >= MANY_IPS:
            self._alert("many-addresses", "warning", None, mac, None, f"claimed {len(claims)} different IP addresses in 5 minutes")
        if is_reply:
            times = self.replies[mac]
            times.append(now)
            while now - times[0] > FLOOD_WINDOW:
                times.popleft()
            if len(times) >= FLOOD_REPLIES:
                self._alert("flood", "warning", None, mac, None, "is flooding the network with ARP replies")

    def _track(self, ip, mac, now, count):
        d = self.devices.get(ip)
        if d is None:
            if len(self.devices) >= KEEP_DEVICES:
                oldest = min((i for i in self.devices if i != self.gateway_ip), key=lambda i: self.devices[i]["last_seen"])
                del self.devices[oldest]
                self.changes.pop(oldest, None)
            self.devices[ip] = {"mac": mac, "hostname": None, "first_seen": now, "last_seen": now,
                                "count": int(count), "is_gateway": ip == self.gateway_ip}
            return True
        changed = d["mac"] != mac
        if changed and ip != self.gateway_ip:
            times = self.changes[ip]
            times.append(now)
            while now - times[0] > FLAP_WINDOW:
                times.popleft()
            if len(times) >= FLAPS:
                self._alert("fight", "critical", ip, mac, d["mac"], "and another device are both claiming this address")
            elif now - d["last_seen"] < MOVED_AFTER:
                self._alert("changed", "warning", ip, mac, d["mac"], "took over this address from another device")
            d["mac"], d["hostname"] = mac, None
        # The gateway keeps showing its trusted address, never the impostor's.
        if ip == self.gateway_ip:
            d["mac"] = self.trusted[ip]
            changed = False
        d["last_seen"] = now
        d["count"] += int(count)
        return changed

    def _alert(self, kind, severity, ip, mac, expected, text):
        now = self.clock()
        for a in self.alerts:
            if (a["kind"], a["ip"], a["mac"]) == (kind, ip, mac) and now - a["last"] < ACTIVE_FOR:
                a["last"], a["times"] = now, a["times"] + 1
                return
        known = [i for i, d in self.devices.items() if d["mac"] == mac and i != ip]
        who = f"{mac}" + (f" (also seen as {', '.join(known[:3])})" if known else "")
        alert = {"id": self.next_id, "kind": kind, "severity": severity, "ip": ip, "mac": mac, "expected": expected,
                 "message": f"{who} {text}.", "first": now, "last": now, "times": 1, "dismissed": False}
        self.next_id += 1
        self.alerts.insert(0, alert)
        del self.alerts[KEEP_ALERTS:]
        self.save()
        if self.on_alert:
            self.on_alert(dict(alert))

    def is_active(self, alert):
        return not alert["dismissed"] and self.clock() - alert["last"] < ACTIVE_FOR

    def dismiss(self, alert_id):
        with self.lock:
            for a in self.alerts:
                if a["id"] == alert_id:
                    a["dismissed"] = True
                    self.save()
                    return True
            return False

    def trust_gateway(self, mac):
        """The user replaced the router. Only an address that raised an alert can be chosen."""
        mac = mac.lower()
        with self.lock:
            seen = [a for a in self.alerts if a["kind"] == "gateway" and a["ip"] == self.gateway_ip and a["mac"] == mac]
            if not seen:
                return False
            self.trusted[self.gateway_ip] = mac
            if self.gateway_ip in self.devices:
                self.devices[self.gateway_ip].update(mac=mac, hostname=None)
            for a in seen:
                a["dismissed"] = True
            self.save()
            return True

    def set_hostname(self, ip, mac, name):
        with self.lock:
            d = self.devices.get(ip)
            if d and d["mac"] == mac:
                d["hostname"] = name

    def snapshot(self):
        with self.lock:
            flagged = {a["ip"]: a["message"] for a in reversed(self.alerts) if a["ip"] and self.is_active(a)}
            return {
                "gateway_ip": self.gateway_ip,
                "gateway_mac": self.trusted.get(self.gateway_ip),
                "devices": [{**d, "ip": ip, "private_mac": is_private_mac(d["mac"]), "alert": flagged.get(ip)}
                            for ip, d in self.devices.items()],
                "alerts": [{**a, "active": self.is_active(a)} for a in self.alerts],
            }

    def save(self):
        if not self.state_file:
            return
        with self.lock:
            text = json.dumps({"trusted": self.trusted, "devices": self.devices, "alerts": self.alerts, "next_id": self.next_id})
            part = f"{self.state_file}.part"
            with open(part, "w") as f:
                f.write(text)
            os.replace(part, self.state_file)

    def _load(self):
        if not self.state_file or not os.path.exists(self.state_file):
            return
        try:
            with open(self.state_file) as f:
                s = json.load(f)
            self.trusted, self.devices, self.alerts, self.next_id = s["trusted"], s["devices"], s["alerts"], s["next_id"]
        except (ValueError, KeyError):
            os.replace(self.state_file, f"{self.state_file}.broken")
            print("The saved state could not be read, so it was set aside. Starting fresh.")
