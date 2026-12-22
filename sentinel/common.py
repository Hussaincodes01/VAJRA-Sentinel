"""What every service shares: settings, trusted public keys, the lab clock, the gate check and the evidence outbox."""
from __future__ import annotations

import contextlib
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from forensics import canonical, iso

from .channel import ChannelError, Refused, SecureApp, SecureClient
from .pqc import KemKey, SigningKey

HOME = Path(os.environ.get("VAJRA_HOME", "/var/lib/vajra"))
NET = {"controller": ("10.77.0.1", 8000), "pay-a": ("10.77.1.2", 8100), "pay-b": ("10.77.2.2", 8100), "risk": ("10.77.3.2", 8200),
       "ledger": ("10.77.4.2", 8300), "vault": ("10.77.5.2", 8400), "monitor": ("10.77.6.2", 8500)}
PAY_NODES = ("pay-a", "pay-b")
log = logging.getLogger("vajra")


def now() -> float:
    """Server time. In the lab, tests may move a shared offset kept in a file that only root can write."""
    try:
        return time.time() + float((HOME / "clock").read_text() or 0)
    except (OSError, ValueError):
        return time.time()


class Trust:
    """Public keys, from a file only the deployer can write. Re-read when it changes."""

    def __init__(self, path=None):
        self.path, self.at, self.keys = path or HOME / "trust.json", None, {}

    def _load(self):
        at = self.path.stat().st_mtime_ns
        if at != self.at:
            self.keys, self.at = json.loads(self.path.read_text()), at

    def __call__(self, name) -> dict | None:
        self._load()
        return self.keys.get(name, {}).get("sign") if isinstance(name, str) else None

    def by_kid(self, kid) -> dict | None:
        """Any key that was ever enrolled, including retired ones, so that old evidence can still be checked."""
        self._load()
        return self.keys.get("_history", {}).get(kid)

    def kem(self, name) -> dict:
        self._load()
        return self.keys[name]["kem"]


def load_keys(name: str) -> tuple[SigningKey, KemKey]:
    d = HOME / "keys" / name
    return SigningKey((d / "sign.key").read_bytes()), KemKey((d / "kem.key").read_bytes())


class Service:
    """One service process: its identity, its clients, its gate checks and its evidence stream."""

    def __init__(self, name: str):
        self.name, self.trust = name, Trust()
        self.key, self.kem = load_keys(name)
        self.state = HOME / "state" / name
        self.clients, self.gate_cache, self.controller_down = {}, {}, 0.0
        self.events = Outbox(self)

    def client(self, to: str) -> SecureClient:
        if to not in self.clients:
            self.clients[to] = SecureClient(*NET[to], to, self.trust, (self.name, self.key), timeout=2.0 if to == "controller" else 6.0)
        return self.clients[to]

    def emit(self, kind, data, **links):
        return self.events.emit(kind, data, **links)

    # -------------------------------------------------------------- the gate: is this caller still trusted, right now?
    def gate(self, request: Request, token: str | None = None, only: tuple = (), ttl: float = 0) -> dict:
        peer, kid = request.state.peer, getattr(request.state, "kid", None)
        if only and peer not in only:
            self.emit("access_denied", {"what": request.url.path, "why": "caller is not allowed on this route", "peer": peer})
            raise HTTPException(403, "this service may not call that route")
        if peer in ("deployer", "observer") and token is None:
            return {"peer_ok": True, "user": None, "token_error": None, "monitor_ok": False, "policy": None}      # offline keys, not workloads
        k = (peer, kid, token)
        hit = self.gate_cache.get(k)
        if ttl and hit and hit[0] > time.time():
            return hit[1]
        if ttl and self.controller_down > time.time():
            raise HTTPException(503, "controller unavailable")
        try:
            g = self.client("controller").ok("POST", "/v1/gate", {"peer": peer, "kid": kid, "token": token})
        except (ChannelError, OSError) as e:
            log.warning("gate check failed: %s", e)
            self.controller_down = time.time() + 2
            raise HTTPException(503, "controller unavailable; refusing to continue without it") from e
        if peer and not g["peer_ok"]:
            self.emit("access_denied", {"what": request.url.path, "why": "service identity is revoked or quarantined", "peer": peer, "kid": kid})
            raise HTTPException(403, "service identity is revoked or quarantined")
        if ttl:
            self.gate_cache[k] = (time.time() + ttl, g)
        return g

    def user(self, request: Request, token: str | None, *roles) -> dict:
        """The verified user behind a session token. Nothing the client says about itself is used."""
        g = self.gate(request, token)
        u = g.get("user")
        if not u:
            self.emit("access_denied", {"what": request.url.path, "why": g.get("token_error") or "no valid session"})
            raise HTTPException(401, "sign in again")
        if roles and u["role"] not in roles:
            self.emit("access_denied", {"what": request.url.path, "why": f"role {u['role']} is not allowed", "user": u["id"]})
            raise HTTPException(403, "not allowed")
        return u

    def serve(self, app: FastAPI, **kw):
        import uvicorn
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
        self.events.start()
        wrapped = SecureApp(app, self.name, self.key, self.trust, on_refused=self._refused, **kw)
        host, port = NET[self.name]
        uvicorn.run(wrapped, host=host, port=port, log_level="warning", limit_concurrency=200, timeout_keep_alive=5, server_header=False)

    _last = {}

    def _refused(self, why, who):
        n, t = self._last.get((why, who), (0, 0))
        if time.time() - t > 1:                                # one record a second per reason, with a count, so a flood cannot fill the vault
            self.emit("channel_refused", {"why": why, "claimed_identity": who, "suppressed_since_last": n})
            self._last[why, who] = (0, time.time())
        else:
            self._last[why, who] = (n + 1, t)


class Rows(list):
    """A finished result: every row was read while the lock was held."""
    rowcount = -1

    def fetchone(self):
        return self[0] if self else None

    def fetchall(self):
        return self


class Db:
    """One SQLite connection used by many threads. Statements run one at a time, and nobody sees a half-done transaction."""

    def __init__(self, path, schema: str, row_factory=None):
        self.lock = threading.RLock()
        self.raw = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=3)
        self.raw.row_factory = row_factory
        self.raw.executescript("PRAGMA synchronous=FULL;" + schema)

    def execute(self, sql, args=()) -> Rows:
        with self.lock:
            cur = self.raw.execute(sql, args)
            out = Rows(cur.fetchall())
            out.rowcount, out.names = cur.rowcount, [d[0] for d in cur.description or ()]
            return out

    @contextlib.contextmanager
    def transaction(self):
        with self.lock:
            self.raw.execute("BEGIN IMMEDIATE")
            try:
                yield self
                self.raw.execute("COMMIT")
            except BaseException:
                if self.raw.in_transaction:
                    self.raw.execute("ROLLBACK")
                raise


def bearer(request: Request) -> str | None:
    h = request.headers.get("authorization", "")
    return h[7:] if h.startswith("Bearer ") else None


def make_app(svc: Service, title: str) -> FastAPI:
    app = FastAPI(title=title, docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid(request, e):
        problems = [{"field": ".".join(map(str, x["loc"][1:])), "problem": x["msg"]} for x in e.errors()][:10]
        svc.emit("request_rejected", {"what": request.url.path, "problems": problems})
        return JSONResponse({"detail": json.loads(json.dumps(problems))}, 422)
    return app


# ------------------------------------------------------------------ evidence outbox
class Outbox:
    """Events are written to disk first, then pushed to the vault until it confirms them. A plain local log is kept too."""

    def __init__(self, svc):
        self.svc, self.lock, self.wake = svc, threading.Lock(), threading.Event()
        svc.state.mkdir(parents=True, exist_ok=True)
        self.db = Db(svc.state / "outbox.db", "CREATE TABLE IF NOT EXISTS outbox(seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL, sent INTEGER DEFAULT 0);")
        self.local = svc.state / "local-events.jsonl"

    def emit(self, kind: str, data: dict, tx_id=None, incident_id=None, tenant=None) -> str:
        with self.lock:
            seq = (self.db.execute("SELECT seq FROM sqlite_sequence WHERE name='outbox'").fetchone() or [0])[0] + 1
            ev = {"event_id": uuid.uuid4().hex, "source": self.svc.name, "seq": seq, "kind": kind, "event_utc": iso(now()),
                  "tx_id": tx_id, "incident_id": incident_id, "tenant": tenant, "data": data}
            body = canonical({"event": ev, "sig": self.svc.key.sign("event", canonical(ev))}).decode()
            self.db.execute("INSERT INTO outbox(seq, body) VALUES(?,?)", (seq, body))
            with open(self.local, "a") as f:
                f.write(json.dumps({"seq": seq, "event_id": ev["event_id"], "kind": kind, "at": ev["event_utc"]}) + "\n")
        self.wake.set()
        return ev["event_id"]

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            self.wake.wait(1.0)
            self.wake.clear()
            try:
                while rows := self.db.execute("SELECT seq, body FROM outbox WHERE sent=0 ORDER BY seq LIMIT 50").fetchall():
                    self.svc.client("vault").ok("POST", "/v1/events", {"items": [json.loads(b) for _, b in rows]})
                    self.db.execute("UPDATE outbox SET sent=1 WHERE seq<=?", (rows[-1][0],))
            except (ChannelError, OSError, sqlite3.Error):
                time.sleep(0.5)                                # the vault is away; the events stay on disk
