"""A VAJRA Pay node: the public API. It creates the immutable payment request and carries it through; it cannot approve or move money."""
from __future__ import annotations

import json
import re
import secrets
import sys
import threading
import time
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from features import request_digest
from forensics import iso
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from .channel import ChannelError, Refused
from .common import Db, Service, bearer, log, make_app, now
from .risk import intent_digest

INTENT_TTL, RATE, BURST = 30, 20.0, 40
SAFE_ID = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$"


class Payment(BaseModel):
    """What a client may say. Anything else, such as a status, a role or a risk score, is refused."""
    model_config = ConfigDict(extra="forbid")
    asset: str = Field(pattern="^(INR|BTC)$")
    amount_minor: StrictInt = Field(gt=0, le=10 ** 15)
    recipient_id: StrictStr = Field(pattern=SAFE_ID)
    device_id: StrictStr = Field(pattern=SAFE_ID)
    idempotency_key: StrictStr = Field(pattern=SAFE_ID)
    memo: StrictStr = Field(default="", max_length=140)
    return_url: StrictStr | None = Field(default=None, max_length=300)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: StrictStr
    password: StrictStr


class Pay(Service):
    def __init__(self, name):
        super().__init__(name)
        self.lock, self.buckets = threading.RLock(), {}
        self.db = Db(self.state / "pay.db", """CREATE TABLE IF NOT EXISTS payments(tx_id TEXT PRIMARY KEY, owner TEXT, idem TEXT, client TEXT, intent TEXT, state TEXT, expires REAL,
                                 decision TEXT, receipt TEXT, note TEXT, memo TEXT, return_url TEXT, UNIQUE(owner, idem));""")

    def limit(self, who):
        with self.lock:
            n, t = self.buckets.get(who, (BURST, time.time()))
            n = min(BURST, n + (time.time() - t) * RATE)
            self.buckets[who] = (max(n - 1, 0), time.time())
        if n < 1:
            self.count = getattr(self, "count", 0) + 1
            if time.time() - getattr(self, "said", 0) > 1:
                self.said = time.time()
                self.emit("rate_limited", {"who": who, "limit_per_sec": RATE, "refused_so_far": self.count})
            raise HTTPException(429, "too many requests")

    def move(self, tx, state, note="", **cols):
        """The state machine. A final state never changes again."""
        row = self.row(tx)
        if row["state"] in ("COMMITTED", "DENIED", "EXPIRED", "REFUSED"):
            return row
        sets = "".join(f", {k}=?" for k in cols)
        self.db.execute(f"UPDATE payments SET state=?, note=?{sets} WHERE tx_id=?", (state, note, *cols.values(), tx))
        if state != row["state"] or note != row["note"]:
            self.emit("payment_state", {"from": row["state"], "to": state, "note": note}, tx_id=tx, tenant=json.loads(row["intent"])["tenant"])
        return self.row(tx)

    def row(self, tx):
        r = self.db.execute("SELECT * FROM payments WHERE tx_id=?", (tx,))
        return dict(zip(r.names, r[0])) if r else None

    def view(self, r):
        i = json.loads(r["intent"])
        d = json.loads(r["decision"])["decision"] if r["decision"] else None
        rec = json.loads(r["receipt"])["receipt"] if r["receipt"] else None
        return {"tx_id": r["tx_id"], "state": r["state"], "note": r["note"], "asset": i["asset"], "amount_minor": i["amount_minor"], "recipient_id": i["recipient_id"], "memo": r["memo"],
                "return_url": r["return_url"], "expires_at_utc": i["expires_at_utc"], "intent_digest": intent_digest(i), "decision": d and {k: d[k] for k in ("decision_id", "decision", "risk_score", "rules", "approvals", "expires_at_utc")},
                "receipt": rec and {k: rec[k] for k in ("seq", "hash", "balance_before", "balance_after", "at_utc")}}

    def create(self, b: Payment, u, policy) -> dict:
        client = b.model_dump_json()
        with self.lock:
            old = self.db.execute("SELECT tx_id, client FROM payments WHERE owner=? AND idem=?", (u["id"], b.idempotency_key)).fetchone()
            if old:
                if old[1] != client:
                    self.emit("idempotency_conflict", {"why": "same key, different payment"}, tx_id=old[0], tenant=u["tenant"])
                    raise HTTPException(409, "this idempotency key was used for a different payment")
                return self.row(old[0])
            if b.return_url:
                p = urlsplit(b.return_url)
                if p.scheme != "https" or p.hostname not in policy["tenants"][u["tenant"]]["return_hosts"] or p.username or "\\" in b.return_url:
                    self.emit("redirect_refused", {"host": str(p.hostname)[:100]}, tenant=u["tenant"])
                    raise HTTPException(422, "return_url is not on the allowed list")
            t, tx = now(), "TX-" + secrets.token_hex(6).upper() + "0"
            i = {"tx_id": tx, "request_id": "RQ-" + secrets.token_hex(6).upper() + "0", "asset": b.asset, "amount_minor": b.amount_minor, "sender_id": u["id"], "recipient_id": b.recipient_id,
                 "device_id": b.device_id, "session_id": u["session"], "created_at_utc": iso(t), "expires_at_utc": iso(t + INTENT_TTL)}
            i = {**i, "request_digest": request_digest(i), "tenant": u["tenant"]}
            self.db.execute("INSERT INTO payments(tx_id,owner,idem,client,intent,state,expires,note,memo,return_url) VALUES(?,?,?,?,?,'PENDING',?,'',?,?)",
                            (tx, u["id"], b.idempotency_key, client, json.dumps(i), t + INTENT_TTL, b.memo, b.return_url))
        self.emit("payment_requested", {"intent": i, "intent_digest": intent_digest(i), "node": self.name}, tx_id=tx, tenant=u["tenant"])
        return self.row(tx)

    def advance(self, tx, token) -> dict:
        """PENDING -> decision -> settlement. If a dependency is away the payment stays pending; nothing is ever assumed."""
        with self.lock:
            r = self.settle_expiry(self.row(tx))
            if r["state"] != "PENDING":
                return r
            auth, intent = {"authorization": f"Bearer {token}"}, json.loads(r["intent"])
            try:
                dec = self.client("risk").ok("POST", "/v1/evaluate", {"intent": intent}, headers=auth)
            except Refused as e:
                return self.move(tx, "PENDING" if e.status >= 500 else "REFUSED", f"risk service refused: {e.detail}"[:200])
            except (ChannelError, OSError):
                return self.move(tx, "PENDING", "no decision yet: the risk service is unreachable")
            kind = dec["decision"]["decision"]
            if kind != "ALLOW":
                return self.move(tx, {"HOLD": "HELD", "DENY": "DENIED"}[kind], ", ".join(dec["decision"]["rules"]), decision=json.dumps(dec))
            return self.finish(tx, dec, auth)

    def finish(self, tx, dec, auth):
        self.db.execute("UPDATE payments SET decision=? WHERE tx_id=?", (json.dumps(dec), tx))
        try:
            out = self.client("ledger").ok("POST", "/v1/settle", {"intent": json.loads(self.row(tx)["intent"]), "decision": dec}, headers=auth)
        except Refused as e:
            return self.move(tx, "PENDING" if e.status >= 500 else "REFUSED", f"ledger refused: {e.detail}"[:200])
        except (ChannelError, OSError):
            return self.move(tx, "PENDING", "the ledger has not confirmed; outcome not known yet")
        if out["status"] != "COMMITTED":
            return self.move(tx, "REFUSED", "ledger refused: " + ", ".join(out["failed_checks"]))
        return self.move(tx, "COMMITTED", "", receipt=json.dumps(out))

    def settle_expiry(self, r):
        """Before calling a payment expired, ask the ledger: it is the only one that knows whether money moved."""
        if r["state"] == "PENDING" and now() >= r["expires"]:
            try:
                out = self.client("ledger").ok("GET", f"/v1/tx/{r['tx_id']}")
            except (ChannelError, OSError):
                return self.move(r["tx_id"], "PENDING", "expired here; waiting for the ledger to confirm that nothing was debited")
            if out["status"] == "COMMITTED":
                return self.move(r["tx_id"], "COMMITTED", "recovered from the ledger", receipt=json.dumps(out))
            return self.move(r["tx_id"], "EXPIRED", "no decision in time; no debit" if not r["decision"] else "not settled in time; no debit")
        return r

    def sweep(self):
        while True:
            time.sleep(1)
            for (tx,) in self.db.execute("SELECT tx_id FROM payments WHERE state='PENDING' AND expires<=?", (now(),)).fetchall():
                try:
                    with self.lock:
                        self.settle_expiry(self.row(tx))
                except Exception:
                    log.exception("sweep failed for %s", tx)


def build(p: Pay):
    app = make_app(p, "VAJRA Pay")

    @app.middleware("http")
    async def browser_rules(request: Request, call_next):
        """No cookies are ever read, so a foreign page has no authority to borrow; cross-site calls are refused as well."""
        from fastapi.responses import JSONResponse
        if request.headers.get("origin") is not None and request.method != "GET":
            p.emit("cross_origin_refused", {"origin": request.headers["origin"][:100], "had_cookie": "cookie" in request.headers})
            return JSONResponse({"detail": "cross-origin requests are not accepted"}, 403)
        return await call_next(request)

    def user(request, *roles):
        u = p.user(request, bearer(request), *roles)
        p.limit(u["id"])
        return u

    @app.get("/health")
    def health():
        return {"status": "ok", "service": p.name}

    @app.post("/v1/login")
    def login(b: Login):
        p.limit("login")
        try:
            status, data = p.client("controller").call("POST", "/v1/login", b.model_dump())
        except (ChannelError, OSError) as e:
            raise HTTPException(503, "sign-in is unavailable") from e
        if status != 200:
            raise HTTPException(status, data["detail"])
        return data

    @app.post("/v1/payments")
    def pay(b: Payment, request: Request):
        u = user(request, "user")
        r = p.create(b, u, p.gate(request, bearer(request))["policy"]["policy"])
        return p.view(p.advance(r["tx_id"], bearer(request)))

    @app.get("/v1/payments/{tx_id}")
    def status(tx_id: str, request: Request):
        u, r = user(request), p.row(tx_id)
        if not r or r["owner"] != u["id"]:
            p.emit("access_denied", {"what": "payment status", "why": "not the owner", "user": u["id"], "resource": tx_id[:64]}, tenant=u["tenant"])
            raise HTTPException(404, "no such payment")
        return p.view(p.settle_expiry(r))

    @app.post("/v1/payments/{tx_id}/approve")
    def approve(tx_id: str, request: Request):
        u, r = user(request, "approver"), p.row(tx_id)
        if not r or json.loads(r["intent"])["tenant"] != u["tenant"]:
            raise HTTPException(404, "no such payment")
        auth = {"authorization": f"Bearer {bearer(request)}"}
        try:
            status, dec = p.client("risk").call("POST", "/v1/approve", {"tx_id": tx_id}, headers=auth)
        except (ChannelError, OSError) as e:
            raise HTTPException(503, "approvals are unavailable") from e
        if status != 200:
            raise HTTPException(status, dec["detail"])
        with p.lock:
            return p.view(p.finish(tx_id, dec, auth) if dec["decision"]["decision"] == "ALLOW" and r["state"] == "HELD" else r)

    @app.get("/v1/balance")
    def balance(request: Request):
        user(request)
        try:
            return p.client("ledger").ok("GET", "/v1/balance", headers={"authorization": request.headers["authorization"]})
        except (ChannelError, OSError) as e:
            raise HTTPException(503, "the ledger is unavailable") from e
    return app


def main():
    name = sys.argv[1]
    if not re.fullmatch("pay-[ab]", name):
        raise SystemExit("usage: python -m sentinel.pay pay-a|pay-b")
    p = Pay(name)
    threading.Thread(target=p.sweep, daemon=True).start()
    log.info("%s ready", name)
    p.serve(build(p), anonymous=True)


if __name__ == "__main__":
    main()
