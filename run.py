import os
import threading

import uvicorn

from scripts.arp_sniffer import start_sniffing
from server.main import app

if __name__ == "__main__":
    threading.Thread(target=start_sniffing, daemon=True).start()
    # Only this computer can open the dashboard, unless ARP_HOST says otherwise: it lists every device on the network.
    uvicorn.run(app, host=os.environ.get("ARP_HOST", "127.0.0.1"), port=int(os.environ.get("ARP_PORT", "8000")), log_level="warning")
