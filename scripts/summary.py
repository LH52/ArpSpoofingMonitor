"""One small file about the network for other programs, such as a security dashboard: who is here, what is new, what is wrong."""
import json
import os

SETTLE = 100             # a new device gets this long to tell its name
KEEP = 7 * 86400
SPOOFING = ("gateway", "own-address", "fight")


def display_name(inventory, mac):
    d = inventory.devices[mac]
    return inventory.name(mac) or (f"{d['vendor']} device" if d["vendor"] else "Unknown device")


def build(detector, inventory, clock):
    with inventory.lock, detector.lock:
        now, hour = clock(), int(clock() // 3600)
        names, latest, news = {}, {}, []
        for mac, d in inventory.devices.items():
            for ip, (_, last) in d["ips"].items():
                if last > latest.get(ip, 0):
                    names[ip], latest[ip] = display_name(inventory, mac), last
        for e in inventory.events:
            d = inventory.devices.get(e["mac"])
            if e["kind"] != "new" or d is None or not SETTLE <= now - e["time"] < KEEP:
                continue
            name, ip = display_name(inventory, e["mac"]), max(d["ips"], key=lambda i: d["ips"][i][1], default="?")
            about = ", ".join(x for x in (d["maker"] or d["vendor"], d["model"], d["system"]) if x)
            news.append({"id": f"new {e['mac']} {int(e['time'])}", "time": e["time"], "level": "yellow", "title": f"New device on your network: {name}",
                         "text": f"{name} joined for the first time at {ip}" + (f" ({about})" if about else "") + ". If nobody you know did that, change the "
                                 "Wi-Fi password. Phones can also show up as new when they change their private address."})
        for a in detector.alerts:
            if now - a["first"] >= KEEP or a["dismissed"]:
                continue
            critical = a["severity"] == "critical"
            news.append({"id": f"alert {a['id']} {int(a['first'])}", "time": a["first"],
                         # an address that moved is usually the router handing it to someone else
                         "level": "red" if critical else "note" if a["kind"] == "changed" else "yellow",
                         "title": "Someone may be spoofing your network" if a["kind"] in SPOOFING else "Odd behaviour on your network",
                         "text": (f"{names[a['ip']]} ({a['ip']}): " if a["ip"] in names else "") + a["message"]
                                 + (" Until you know what it is, avoid logging in to anything important on this network." if critical else "")})
        return {
            "time": now, "names": names, "news": sorted(news, key=lambda n: n["time"]),
            "known": len(inventory.devices), "online": sorted(display_name(inventory, m) for m in inventory.online if m in inventory.devices),
            "new_this_week": sum(now - d["first"] < KEEP for d in inventory.devices.values()),
            # how many devices were around in each of the last 24 hours, oldest first
            "hours": [sum(1 for d in inventory.devices.values() if d["hours"].get(str(h))) for h in range(hour - 23, hour + 1)],
        }


def write(path, detector, inventory, clock):
    text = json.dumps(build(detector, inventory, clock))
    fd = os.open(f"{path}.part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(f"{path}.part", path)
