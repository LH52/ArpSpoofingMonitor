"""Listens for ARP packets and passes them to the detector."""
import os
import queue
import shlex
import socket
import struct
import subprocess
import threading
import time

from scapy.all import ARP, Ether, conf, get_if_addr, get_if_hwaddr, sniff

from scripts.detector import Detector

IFACE = os.environ.get("ARP_IFACE")              # empty: the interface that leads to the internet
STATE_FILE = os.environ.get("ARP_STATE_FILE", "arp-state.json")
ALERT_COMMAND = os.environ.get("ARP_ALERT_COMMAND")  # run for each critical alert; the message is on standard input

lookups = queue.Queue(maxsize=200)
outgoing = queue.Queue(maxsize=50)
status = {"iface": None, "listening": False, "error": None}


def report(alert):
    print(f"[{alert['severity'].upper()}] {alert['ip'] or ''} {alert['message']}", flush=True)
    if ALERT_COMMAND and alert["severity"] == "critical":
        try:
            outgoing.put_nowait(alert)
        except queue.Full:
            pass


detector = Detector(STATE_FILE, report)


def send_alerts():
    while True:
        a = outgoing.get()
        text = f"{a['message']}\n\nAddress: {a['ip']}\nClaimed by: {a['mac']}\nExpected: {a['expected']}\n"
        for attempt in range(5):
            try:
                subprocess.run(shlex.split(ALERT_COMMAND), input=text, text=True, timeout=60, check=True)
                break
            except (OSError, subprocess.SubprocessError) as e:
                print(f"Could not send the alert: {e}", flush=True)
                time.sleep(30)


def get_hostname_nbns(ip, timeout=1):
    """Ask a Windows computer for its name."""
    question = struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack(">HH", 0x21, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((ip, 137))
            s.send(question)
            return parse_nbns(s.recv(1024))
    except OSError:
        return None


def parse_nbns(data):
    if len(data) < 57:
        return None
    for i in range(data[56]):
        entry = data[57 + 18 * i:75 + 18 * i]
        if len(entry) == 18 and entry[15] == 0 and not entry[16] & 0x80:   # the computer's own name, not its group
            return entry[:15].decode("ascii", "ignore").strip() or None
    return None


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return get_hostname_nbns(ip) or "Unknown"


def look_up_names():
    # Slow, so it has its own thread: a lookup must never hold up the packets.
    while True:
        ip, mac = lookups.get()
        detector.set_hostname(ip, mac, get_hostname(ip))


def want_name(ip):
    d = detector.devices.get(ip)
    if d:
        try:
            lookups.put_nowait((ip, d["mac"]))
        except queue.Full:
            pass


def handle_packet(packet):
    if not packet.haslayer(ARP):
        return
    arp = packet[ARP]
    if arp.op not in (1, 2) or arp.ptype != 0x0800:
        return
    frame_mac = packet[Ether].src if packet.haslayer(Ether) else None
    if detector.observe(arp.psrc, arp.hwsrc, frame_mac, is_reply=arp.op == 2):
        want_name(arp.psrc)


def find_network():
    """Interface, gateway, own address. None while there is no network."""
    conf.route.resync()
    routes = [r for r in conf.route.routes if r[0] == 0 and r[1] == 0 and r[2] != "0.0.0.0" and (not IFACE or str(r[3]) == IFACE)]
    if not routes:
        return None
    _, _, gateway, iface, *_ = min(routes, key=lambda r: r[5])
    return iface, gateway, get_if_addr(iface), get_if_hwaddr(iface)


def kernel_mac(ip, iface, path="/proc/net/arp"):
    """The MAC address this computer really uses for `ip` (Linux only)."""
    try:
        with open(path) as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[0] == ip and p[5] == str(iface) and int(p[2], 16) & 2:
                    return p[3]
    except OSError:
        pass
    return None


def watch_system(iface, stop):
    """Follows network changes, and checks this computer's own ARP table in case a packet was missed."""
    last_save = 0
    while not stop.is_set():
        try:
            network = find_network()
            if network is None or str(network[0]) != str(iface):
                stop.set()
                break
            _, gateway, own_ip, own_mac = network
            detector.set_network(gateway, own_ip, own_mac)
            mac = kernel_mac(gateway, iface)
            if mac and detector.observe(gateway, mac, count=False):
                want_name(gateway)
            if time.monotonic() - last_save > 60:
                detector.save()
                last_save = time.monotonic()
        except Exception as e:   # this thread has to outlive a network hiccup
            print(f"Check failed: {e}", flush=True)
        stop.wait(10)


def start_sniffing():
    threading.Thread(target=look_up_names, daemon=True).start()
    if ALERT_COMMAND:
        threading.Thread(target=send_alerts, daemon=True).start()
    for ip in list(detector.devices):
        if not detector.devices[ip]["hostname"]:
            want_name(ip)
    while True:
        try:
            network = find_network()
            if network is None:
                status.update(listening=False, error="No network connection")
                time.sleep(5)
                continue
            iface, gateway, own_ip, own_mac = network
            detector.set_network(gateway, own_ip, own_mac)
            print(f"Listening on {iface}, gateway {gateway}", flush=True)
            stop = threading.Event()
            threading.Thread(target=watch_system, args=(iface, stop), daemon=True).start()
            status.update(iface=str(iface), listening=True, error=None)
            try:
                while not stop.is_set():
                    sniff(iface=iface, filter="arp", prn=handle_packet, store=False, timeout=30)
            finally:
                stop.set()
        except Exception as e:
            status.update(listening=False, error=str(e))
            print(f"Cannot listen: {e}", flush=True)
            time.sleep(5)
