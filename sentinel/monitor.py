"""The runtime monitor. Once a second it checks every service, looks for processes that do not belong on a Pay node, and
sends a heartbeat. If the heartbeat stops, the policy holds every payment."""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from pathlib import Path

from .channel import ChannelError
from .common import NET, PAY_NODES, Service, log, make_app

BASE_UID = 61001
UID = {n: BASE_UID + i for i, n in enumerate(("controller", "pay-a", "pay-b", "risk", "ledger", "vault", "monitor"))}


class Monitor(Service):
    down, told = {}, set()

    def probe(self, name):
        try:
            with urllib.request.urlopen("http://%s:%d/health" % NET[name], timeout=0.8) as r:
                return json.loads(r.read())["status"]
        except (OSError, ValueError, KeyError):
            return "down"

    def strangers(self):
        """Processes running as a Pay node's user that are not the Pay service."""
        for p in Path("/proc").iterdir():
            if not p.name.isdigit():
                continue
            try:
                uid, cmd = p.stat().st_uid, (p / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            for node in PAY_NODES:
                if uid == UID[node] and cmd[0] and b"sentinel.pay" not in cmd:
                    yield node, p.name, cmd[0].decode(errors="replace")[:80]

    def signal(self, **s):
        try:
            self.client("controller").ok("POST", "/v1/signal", s)
            return True
        except (ChannelError, OSError):
            return False

    def loop(self):
        health = {}

        def sweep():
            while True:
                for n in NET:
                    if n not in ("monitor",):
                        health[n] = self.probe(n)
                time.sleep(0.7)
        threading.Thread(target=sweep, daemon=True).start()
        while True:
            for node, pid, name in self.strangers():
                if (node, pid) not in self.told and self.signal(type="unexpected_process", target=node, detail=f"process {os.path.basename(name)} (pid {pid}) is not in the approved baseline"):
                    self.told.add((node, pid))
            for n, h in list(health.items()):
                if h == "down" and self.down.get(n, 0) == 1:
                    if n == "controller" or not self.signal(type="service_down", target=n, detail="two health checks in a row failed"):
                        self.emit("alert", {"type": "service_down", "target": n, "detail": "two health checks in a row failed", "signal_from": "monitor"})
                self.down[n] = self.down.get(n, 0) + 1 if h == "down" else 0
            try:
                self.client("controller").ok("POST", "/v1/heartbeat", {"health": dict(health)})
            except (ChannelError, OSError):
                pass
            time.sleep(1)


def main():
    m = Monitor("monitor")
    app = make_app(m, "VAJRA monitor")

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "monitor"}
    threading.Thread(target=m.loop, daemon=True).start()
    log.info("monitor ready")
    m.serve(app)


if __name__ == "__main__":
    main()
