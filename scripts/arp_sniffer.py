from scapy.all import sniff, ARP, conf, get_if_addr
from scapy.layers.netbios import NBNSQueryRequest, NBNSQueryResponse
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import sr1
from datetime import datetime
import socket

IFACE = "Wi-Fi"

def get_gateway_for_iface(iface_name):
    my_ip = get_if_addr(iface_name)
    for net, mask, gw, _, addr, metric in conf.route.routes:
        if net == 0 and mask == 0 and addr == my_ip:
            return gw
    return None

GATEWAY_IP = get_gateway_for_iface(IFACE)
print(f"Detected gateway: {GATEWAY_IP}")

devices = {}

def get_hostname_nbns(ip, timeout=1):
    try:
        pkt = IP(dst=ip) / UDP(sport=137, dport=137) / NBNSQueryRequest(
            QUESTION_NAME="*", QUESTION_TYPE=0x21
        )
        resp = sr1(pkt, timeout=timeout, verbose=0)
        if resp and resp.haslayer(NBNSQueryResponse):
            raw_name = resp[NBNSQueryResponse].RR_NAME
            return raw_name.decode(errors="ignore").strip()
    except Exception:
        pass
    return None

def get_hostname(ip):
    try:
        socket.setdefaulttimeout(0.5)
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.timeout, socket.gaierror):
        pass
    nbns_name = get_hostname_nbns(ip)
    if nbns_name:
        return nbns_name
    return "Unknown"

def handle_packet(packet):
    if not packet.haslayer(ARP):
        return
    arp = packet[ARP]
    if arp.op not in (1, 2):
        return

    ip = arp.psrc
    mac = arp.hwsrc
    now = datetime.now()
    is_gateway = (ip == GATEWAY_IP)

    if ip not in devices:
        devices[ip] = {
            "mac": mac,
            "hostname": get_hostname(ip),
            "first_seen": now,
            "last_seen": now,
            "count": 1,
            "is_gateway": is_gateway
        }
        tag = " [GATEWAY]" if is_gateway else ""
        print(f"[new] {ip} is-at {mac} ({devices[ip]['hostname']}){tag}")
    else:
        entry = devices[ip]
        if entry["mac"] != mac:
            severity = "CRITICAL" if is_gateway else "ALERT"
            print(f"[{severity}] Possible ARP spoofing! {ip} was {entry['mac']}, now claimed by {mac}")
            entry["mac"] = mac
        entry["last_seen"] = now
        entry["count"] += 1

def start_sniffing():
    sniff(iface=IFACE, filter="arp", prn=handle_packet, store=False)