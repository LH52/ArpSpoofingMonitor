import os
import threading

import uvicorn

from scripts.arp_sniffer import start_sniffing
from server.main import access, app

if __name__ == "__main__":
    host = os.environ.get("ARP_HOST", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost", "::1") and access.pin is None:
        raise SystemExit("Set ARP_PIN_FILE before opening the dashboard to the network.")
    threading.Thread(target=start_sniffing, daemon=True).start()
    # Only this computer can open the dashboard, unless ARP_HOST says otherwise.
    uvicorn.run(app, host=host, proxy_headers=False, port=int(os.environ.get("ARP_PORT", "8000")), log_level="warning")
