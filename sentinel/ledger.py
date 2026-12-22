"""The protected ledger. The only place where a synthetic balance can change.

It trusts nobody's word: it checks the signed decision, its scope, the approvals, the caller, the user and the funds itself, then
debits and credits in one database transaction. Its database file belongs to its own system user.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from datetime import datetime

from fastapi import HTTPException, Request
from forensics import canonical, iso
from pydantic import BaseModel, ConfigDict, Field

from .common import Db, PAY_NODES, Service, bearer, log, make_app, now
from .pqc import verify
from .risk import intent_digest

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts(owner TEXT, asset TEXT, balance INTEGER NOT NULL CHECK(balance >= 0), PRIMARY KEY(owner, asset));
CREATE TABLE IF NOT EXISTS journal(seq INTEGER PRIMARY KEY, tx_id TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL);
"""


class Settle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: dict
    decision: dict


class SeedAccount(BaseModel):
    owner: str
    asset: str = Field(pattern="^(INR|BTC)$")
    amount_minor: int = Field(ge=0)


class Compensate(BaseModel):
    tx_id: str
    reason: str = Field(min_length=5, max_length=300)


class Ledger(Service):
    def __init__(self):
        super().__init__("ledger")
        self.lock = threading.RLock()
        self.path = self.state / "ledger.db"
        self.db = Db(self.path, SCHEMA)
        os.chmod(self.path, 0o640)
        self.frozen = None

    def balance(self, owner, asset):
        r = self.db.execute("SELECT balance FROM accounts WHERE owner=? AND asset=?", (owner, asset)).fetchone()
        return r[0] if r else 0

    def recorded(self, tx):
        r = self.db.execute("SELECT body, sig FROM journal WHERE tx_id=?", (tx,)).fetchone()
        return r and {"receipt": json.loads(r[0]), "sig": json.loads(r[1])}

    def checks(self, intent, dec, g, peer) -> list[dict]:
        d = dec.get("decision") if isinstance(dec.get("decision"), dict) else {}
        u, policy = g["user"], (g["policy"] or {}).get("policy", {})
        tp = policy.get("tenants", {}).get(intent.get("tenant"), {})
        cap = tp.get("btc_ceiling_minor" if intent.get("asset") == "BTC" else "inr_ceiling_minor", 0)
        amount = intent.get("amount_minor")
        try:
            left = datetime.fromisoformat(d["expires_at_utc"].replace("Z", "+00:00")).timestamp() - now()
        except (KeyError, ValueError, AttributeError):
            left = -1
        ok = [("DECISION_SIGNED_BY_RISK", bool(d) and verify(self.trust("risk"), "decision", canonical(d), dec.get("sig"))),
              ("DECISION_IS_ALLOW", d.get("decision") == "ALLOW"),
              ("DECISION_NOT_EXPIRED", left > 0),
              ("INTENT_UNCHANGED", d.get("intent_digest") == intent_digest(intent) and d.get("tx_id") == intent.get("tx_id")),
              ("SCOPE_MATCHES", all(d.get(k) == intent.get(k) and intent.get(k) for k in ("sender_id", "recipient_id", "asset", "amount_minor", "tenant"))),
              ("USER_AUTHORISED", bool(u) and u["tenant"] == intent.get("tenant") and (u["id"] == intent.get("sender_id") or u["id"] in d.get("approvals", []))),
              ("POLICY_IS_CURRENT", bool(policy) and d.get("policy_version") == policy.get("version")),
              ("ABOVE_CEILING_HAS_APPROVALS", type(amount) is int and amount > 0 and (amount <= cap or len(set(d.get("approvals", [])) - {intent.get("sender_id")}) >= tp.get("approvals_required", 99))),
              ("MONITORING_ALIVE", g["monitor_ok"]),
              ("LEDGER_NOT_FROZEN", self.frozen is None)]
        return [{"check": n, "ok": bool(v)} for n, v in ok]

    def settle(self, intent: dict, dec: dict, g: dict, peer: str) -> dict:
        tx, tenant = str(intent.get("tx_id"))[:80], intent.get("tenant") if isinstance(intent.get("tenant"), str) else None
        checks = self.checks(intent, dec, g, peer)
        bad = [c["check"] for c in checks if not c["ok"]]
        sender, asset = intent.get("sender_id"), intent.get("asset")
        if bad:
            self.emit("settlement_refused", {"failed_checks": bad, "checks": checks, "via": peer, "offered_decision": (dec.get("decision") or {}).get("decision_id") if isinstance(dec.get("decision"), dict) else None,
                                             "offered_digest": hashlib.sha256(canonical(dec)).hexdigest(), "balance_minor": self.balance(str(sender), str(asset)), "asset": str(asset)[:8], "debited": False}, tx_id=tx, tenant=tenant)
            return {"status": "REFUSED", "failed_checks": bad}
        with self.lock:
            if old := self.recorded(tx):
                if old["receipt"]["intent_digest"] != intent_digest(intent):
                    raise HTTPException(409, "this tx_id is already settled with different content")
                self.emit("settlement_repeated", {"journal_seq": old["receipt"]["seq"], "debited": False, "effect": "the recorded result was returned"}, tx_id=tx, tenant=tenant)
                return {"status": "COMMITTED", **old, "repeated": True}
            body = self.post(tx, "payment", sender, intent["recipient_id"], asset, intent["amount_minor"],
                             {"intent_digest": intent_digest(intent), "intent": intent, "decision": dec, "tenant": tenant, "via": peer})
        if body is None:
            self.emit("settlement_refused", {"failed_checks": ["FUNDS_AVAILABLE"], "checks": checks + [{"check": "FUNDS_AVAILABLE", "ok": False}], "via": peer,
                                             "balance_minor": self.balance(sender, asset), "asset": asset, "debited": False}, tx_id=tx, tenant=tenant)
            return {"status": "REFUSED", "failed_checks": ["FUNDS_AVAILABLE"]}
        r = body["receipt"]
        self.emit("settled", {"journal_seq": r["seq"], "journal_hash": r["hash"], "asset": asset, "amount_minor": r["amount_minor"], "recipient_id": r["recipient"],
                              "balance_before": r["balance_before"], "balance_after": r["balance_after"], "decision_id": dec["decision"]["decision_id"], "via": peer, "debited": True}, tx_id=tx, tenant=tenant)
        return {"status": "COMMITTED", **body, "repeated": False}

    def post(self, tx, kind, src, dst, asset, amount, more) -> dict | None:
        """Debit, credit and journal entry: all three or none."""
        with self.lock, self.db.transaction():
            before = self.balance(src, asset)
            if self.db.execute("UPDATE accounts SET balance=balance-? WHERE owner=? AND asset=? AND balance>=?", (amount, src, asset, amount)).rowcount != 1:
                return None                                                   # nothing was written
            if os.environ.get("VAJRA_FAULT") == "crash_after_debit":          # set only by the lab when it starts this process
                os._exit(9)
            self.db.execute("INSERT INTO accounts VALUES(?,?,?) ON CONFLICT(owner, asset) DO UPDATE SET balance=balance+excluded.balance", (dst, asset, amount))
            receipt, sig = self._entry(tx, kind, {"sender": src, "recipient": dst, "asset": asset, "amount_minor": amount, "balance_before": before, "balance_after": before - amount, **more})
        return {"receipt": receipt, "sig": sig}

    def _entry(self, tx, kind, fields):
        last = self.db.execute("SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1").fetchone() or (0, "0" * 64)
        body = {"seq": last[0] + 1, "tx_id": tx, "kind": kind, "at_utc": iso(now()), "prev": last[1], **fields}
        body["hash"] = hashlib.sha256(canonical(body)).hexdigest()
        sig = self.key.sign("journal", body["hash"].encode())
        self.db.execute("INSERT INTO journal VALUES(?,?,?,?,?,?,?)", (body["seq"], tx, kind, canonical(body).decode(), last[1], body["hash"], json.dumps(sig)))
        return body, sig


def verify_ledger(path, trust) -> list[str]:
    """Independent reconciliation. Reads the database file directly and trusts only signatures and arithmetic."""
    bad, want, prev = [], {}, "0" * 64
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        for seq, tx, kind, body, p, h, sig in db.execute("SELECT * FROM journal ORDER BY seq"):
            b = json.loads(body)
            if b["hash"] != h or b["tx_id"] != tx or hashlib.sha256(canonical({k: v for k, v in b.items() if k != "hash"})).hexdigest() != h:
                bad.append(f"entry {seq} ({tx}): the content was changed")
            if p != prev or b["prev"] != prev:
                bad.append(f"entry {seq} ({tx}): the chain is broken")
            if not verify(trust("ledger"), "journal", h.encode(), json.loads(sig)):
                bad.append(f"entry {seq} ({tx}): the ledger did not sign it")
            if kind == "payment":
                d = b["decision"]["decision"]
                if not verify(trust("risk"), "decision", canonical(d), b["decision"]["sig"]) or d["decision"] != "ALLOW" or \
                        (d["tx_id"], d["amount_minor"], d["asset"], d["sender_id"], d["recipient_id"]) != (tx, b["amount_minor"], b["asset"], b["sender"], b["recipient"]):
                    bad.append(f"entry {seq} ({tx}): no matching signed approval")
            if b["sender"]:
                want[b["sender"], b["asset"]] = want.get((b["sender"], b["asset"]), 0) - b["amount_minor"]
            want[b["recipient"], b["asset"]] = want.get((b["recipient"], b["asset"]), 0) + b["amount_minor"]
            prev = h
        have = {(o, a): n for o, a, n in db.execute("SELECT * FROM accounts")}
        for k in sorted(set(want) | set(have)):
            if want.get(k, 0) != have.get(k, 0):
                bad.append(f"account {k[0]} {k[1]}: balance {have.get(k, 0)} but the journal says {want.get(k, 0)}")
        db.close()
    except (sqlite3.Error, KeyError, ValueError, TypeError) as e:
        bad.append(f"the ledger could not be read: {type(e).__name__}")
    return bad


def build(l: Ledger):
    app = make_app(l, "VAJRA ledger")

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "ledger"}

    @app.post("/v1/settle")
    def settle(b: Settle, request: Request):
        return l.settle(b.intent, b.decision, l.gate(request, bearer(request), only=PAY_NODES), request.state.peer)

    @app.get("/v1/tx/{tx_id}")
    def tx(tx_id: str, request: Request):
        l.gate(request, only=PAY_NODES)
        return {"status": "COMMITTED", **r} if (r := l.recorded(tx_id)) else {"status": "NOT_COMMITTED"}

    @app.get("/v1/balance")
    def balance(request: Request):
        l.gate(request, only=PAY_NODES)
        u = l.user(request, bearer(request))
        return {"owner": u["id"], "INR": l.balance(u["id"], "INR"), "BTC": l.balance(u["id"], "BTC")}

    @app.post("/v1/seed")
    def seed(b: SeedAccount, request: Request):
        l.gate(request, only=("deployer",))
        with l.lock, l.db.transaction():
            if l.db.execute("SELECT 1 FROM accounts WHERE owner=? AND asset=?", (b.owner, b.asset)).fetchone():
                raise HTTPException(409, "the account exists; seeding never changes a balance")
            l.db.execute("INSERT INTO accounts VALUES(?,?,?)", (b.owner, b.asset, b.amount_minor))
            l._entry(f"OPEN-{b.owner}-{b.asset}", "opening", {"sender": None, "recipient": b.owner, "asset": b.asset, "amount_minor": b.amount_minor})
        return {"seeded": b.owner}

    @app.post("/v1/reconcile")
    def reconcile(request: Request):
        l.gate(request, only=("deployer", "observer"))
        problems = verify_ledger(l.path, l.trust)
        l.frozen = "reconciliation failed" if problems else None
        n = l.db.execute("SELECT count(*) FROM journal").fetchone()[0]
        l.emit("ledger_reconciled", {"entries": n, "problems": problems[:20], "frozen": bool(problems)})
        return {"entries": n, "problems": problems, "frozen": bool(problems)}

    @app.post("/v1/compensate")
    def compensate(b: Compensate, request: Request):
        """A correction is a new, linked entry. The original entry is never edited or removed."""
        l.gate(request, only=PAY_NODES)
        u = l.user(request, bearer(request), "admin")
        old = l.recorded(b.tx_id)
        if not old or old["receipt"]["kind"] != "payment":
            raise HTTPException(404, "no such settled payment")
        r, tx = old["receipt"], f"REV-{b.tx_id}"
        if l.recorded(tx):
            raise HTTPException(409, "already compensated")
        out = l.post(tx, "compensation", r["recipient"], r["sender"], r["asset"], r["amount_minor"], {"reverses": b.tx_id, "reason": b.reason, "by": u["id"], "tenant": r["tenant"]})
        if not out:
            raise HTTPException(409, "the recipient no longer has the funds")
        l.emit("compensated", {"reverses": b.tx_id, "by": u["id"], "reason": b.reason, "journal_seq": out["receipt"]["seq"], "amount_minor": r["amount_minor"], "asset": r["asset"]}, tx_id=b.tx_id, tenant=r["tenant"])
        return {"status": "COMMITTED", **out}
    return app


def main():
    os.umask(0o027)
    l = Ledger()
    log.info("ledger ready")
    l.serve(build(l))


if __name__ == "__main__":
    main()
