# ARP Spoofing Monitor

Watches a network for ARP spoofing: a device that pretends to be your router (or another device) to read or block traffic. It only listens for ARP packets. It also asks new devices for their name.

## What it catches

| Alert | Severity |
|---|---|
| Another device claims the router's address | critical |
| Another device claims this computer's address | critical |
| Two devices keep fighting over one address | critical |
| An address in use suddenly moves to another device | warning |
| The sender in the packet differs from the sender of the frame | warning |
| One device claims 5 or more addresses in 5 minutes | warning |
| One device sends 40 or more ARP replies in 10 seconds | warning |

The router's MAC address is remembered the first time it is seen, also after a restart. An impostor never replaces it. If you get a new router, press **I replaced my router** on the alert.

## What it can't catch

- **Attacks aimed only at another device.** On Wi-Fi and on most switches, this computer sees broadcasts and its own traffic. A fake reply sent straight to someone else's phone doesn't pass by here.
- **An attack already running the first time it starts.** Compare the gateway's MAC address on the dashboard with the label on your router once.

## Run it

Needs Python 3.11+ and Node 20.19+. Listening needs administrator rights, and [Npcap](https://npcap.com) on Windows or libpcap on Linux.

```sh
python3 -m venv venv
venv/bin/pip install -r requirements.txt      # Windows: venv\Scripts\pip
cd frontend && npm ci && npm run build && cd ..
sudo venv/bin/python run.py                   # Windows: run venv\Scripts\python run.py as administrator
```

Open http://localhost:8000. While working on the dashboard, run `npm run dev` in `frontend` next to it.

Tests: `venv/bin/python -m unittest`

## Settings (environment variables)

| Name | Default | |
|---|---|---|
| `ARP_IFACE` | the one that leads to the internet | Interface to listen on, such as `wlan0` or `Wi-Fi` |
| `ARP_HOST`, `ARP_PORT` | `127.0.0.1`, `8000` | Where the dashboard is served. `0.0.0.0` opens it to the network, which needs a PIN |
| `ARP_PIN_FILE` | | File with the dashboard's PIN. If it doesn't exist, it is made with a random one. The PIN isn't encrypted on the way, so prefer a VPN such as Tailscale |
| `ARP_ALLOWED_HOSTS` | | Extra names or addresses the dashboard may be opened by, separated by commas |
| `ARP_BEHIND_PROXY` | | `1` if a proxy on this computer, such as `tailscale serve`, passes on visitors. Wrong PINs then count per visitor |
| `ARP_STATE_FILE` | `arp-state.json` | Known devices, alerts and the router's address |
| `ARP_ALERT_COMMAND` | | Command to run for each critical alert, such as a script that sends an email. The message is on standard input |

## Files

- `scripts/detector.py`: decides what is suspicious
- `scripts/arp_sniffer.py`: captures packets and looks up names
- `server/main.py`: API and dashboard
