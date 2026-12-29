import os
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from scripts.arp_sniffer import detector, status

# Other names are refused, so a web page can't reach the monitor by pointing its own domain here.
HOSTS = ["localhost", "127.0.0.1"] + [h for h in os.environ.get("ARP_ALLOWED_HOSTS", "").split(",") if h]

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=HOSTS)


def from_dashboard(x_arp_monitor: str = Header(default="")):
    """Browsers don't let other sites send this header, so they can't press the buttons."""
    if x_arp_monitor != "1":
        raise HTTPException(403)


@app.get("/api/status")
def get_status():
    return {**status, **detector.snapshot()}


@app.post("/api/alerts/{alert_id}/dismiss", dependencies=[Depends(from_dashboard)])
def dismiss(alert_id: int):
    if not detector.dismiss(alert_id):
        raise HTTPException(404)
    return {"ok": True}


class Gateway(BaseModel):
    mac: str


@app.post("/api/gateway", dependencies=[Depends(from_dashboard)])
def trust_gateway(gateway: Gateway):
    if not detector.trust_gateway(gateway.mac):
        raise HTTPException(404)
    return {"ok": True}


DIST = Path(__file__).parent.parent / "frontend" / "dist"
if DIST.is_dir():
    app.mount("/", StaticFiles(directory=DIST, html=True))
