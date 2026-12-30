"""Who may use the dashboard: private addresses only, with a PIN if one is set up."""
import hmac
import ipaddress
import os
import secrets
import time

TAILSCALE = ipaddress.ip_network("100.64.0.0/10")
MAX_FAILS, LOCKED_FOR = 5, 300


def load_pin(path):
    if not path:
        return None
    if not os.path.exists(path):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(f"{secrets.randbelow(10**8):08d}")
    with open(path) as f:
        pin = f.read().strip()
    if len(pin) < 6:
        raise SystemExit(f"The PIN in {path} is shorter than 6 characters.")
    return pin


class Access:
    def __init__(self, pin, clock=time.monotonic):
        self.pin, self.clock = pin, clock
        self.fails = {}   # address -> (wrong tries, time of the last one)

    def check(self, address, pin):
        """0 if allowed, otherwise the HTTP status to answer with."""
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return 403
        if not (ip.is_private or ip.is_loopback or ip in TAILSCALE):
            return 403
        if self.pin is None:
            return 0
        now = self.clock()
        self.fails = {a: f for a, f in self.fails.items() if now - f[1] < LOCKED_FOR}
        tries = self.fails.get(address, (0, 0))[0]
        if tries >= MAX_FAILS:
            return 429
        if hmac.compare_digest(pin.encode(), self.pin.encode()):
            self.fails.pop(address, None)
            return 0
        if pin:   # opening the page without a PIN yet is not a guess
            self.fails[address] = (tries + 1, now)
            print(f"SECURITY wrong-pin {ip}", flush=True)   # for whoever watches the log
        return 401
