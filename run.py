import threading
import uvicorn
from scripts.arp_sniffer import start_sniffing
from server.main import app

if __name__ == "__main__":
    threading.Thread(target=start_sniffing, daemon=True).start()
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")