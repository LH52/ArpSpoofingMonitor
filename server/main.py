from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from scripts.arp_sniffer import devices

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/devices")
def get_devices():
    result = []
    for ip, info in devices.items():
        result.append({
            "ip": ip,
            "mac": info["mac"],
            "hostname": info["hostname"],
            "first_seen": info["first_seen"].strftime("%H:%M:%S"),
            "last_seen": info["last_seen"].strftime("%H:%M:%S"),
            "count": info["count"],
            "is_gateway": info["is_gateway"]
        })
    return result