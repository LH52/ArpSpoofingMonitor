import os
import time
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from scripts.arp_sniffer import detector, discovery, inventory, status
from server.access import Access, load_pin

# Other names are refused, so a web page can't reach the monitor by pointing its own domain here.
HOSTS = ["localhost", "127.0.0.1"] + [h for h in os.environ.get("ARP_ALLOWED_HOSTS", "").split(",") if h]

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=HOSTS)


BEHIND_PROXY = os.environ.get("ARP_BEHIND_PROXY") == "1"
access = Access(load_pin(os.environ.get("ARP_PIN_FILE")))


def allowed(request: Request, x_pin: str = Header(default="")):
    address = request.client.host
    if BEHIND_PROXY and address == "127.0.0.1":
        address = request.headers.get("x-forwarded-for", address).split(",")[-1].strip()
    problem = access.check(address, x_pin)
    if problem:
        raise HTTPException(problem)


def from_dashboard(x_arp_monitor: str = Header(default="")):
    """Browsers don't let other sites send this header, so they can't press the buttons."""
    if x_arp_monitor != "1":
        raise HTTPException(403)


@app.get("/api/status", dependencies=[Depends(allowed)])
def get_status():
    snapshot = detector.snapshot()
    for d in snapshot["devices"]:
        d["info"] = inventory.describe(d["mac"])
    return {**status, **snapshot, "events": inventory.recent_events(), "now": time.time()}


class Nickname(BaseModel):
    nickname: str = Field(max_length=40)


@app.post("/api/devices/{mac}/name", dependencies=[Depends(allowed), Depends(from_dashboard)])
def rename(mac: str, body: Nickname):
    if not inventory.rename(mac, body.nickname):
        raise HTTPException(404)
    return {"ok": True}


@app.post("/api/devices/{mac}/ports", dependencies=[Depends(allowed), Depends(from_dashboard)])
def ports(mac: str):
    found = discovery.check_ports(mac.lower())
    if found is None:
        raise HTTPException(404)
    return found


@app.post("/api/alerts/{alert_id}/dismiss", dependencies=[Depends(allowed), Depends(from_dashboard)])
def dismiss(alert_id: int):
    if not detector.dismiss(alert_id):
        raise HTTPException(404)
    return {"ok": True}


class Gateway(BaseModel):
    mac: str


@app.post("/api/gateway", dependencies=[Depends(allowed), Depends(from_dashboard)])
def trust_gateway(gateway: Gateway):
    if not detector.trust_gateway(gateway.mac):
        raise HTTPException(404)
    return {"ok": True}


DIST = Path(__file__).parent.parent / "frontend" / "dist"
if DIST.is_dir():
    app.mount("/", StaticFiles(directory=DIST, html=True))
