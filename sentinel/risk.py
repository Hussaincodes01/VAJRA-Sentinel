"""The AI risk and policy service. It scores with the VAJRA AI Core, applies the signed policy and signs a scoped decision."""
from __future__ import annotations

import csv
import hashlib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException, Request
from features import DIGEST_FIELDS, clean, request_digest
from forensics import canonical, iso, money
from pydantic import BaseModel, ConfigDict
from vajra_ai_app import Engine, Transaction

from .common import Db, HOME, PAY_NODES, Service, bearer, log, make_app, now
from .pqc import verify


class Intent(Transaction):
    """The immutable payment request, created by the Pay server. Unknown fields are refused."""
    model_config = ConfigDict(extra="forbid")
    tenant: str


class Evaluate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: Intent


class Approve(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tx_id: str


class Seed(BaseModel):
    sender_id: str
    device_id: str


def intent_digest(intent: dict) -> str:
    return hashlib.sha256(canonical(intent)).hexdigest()


def approved_model(trust, path: Path, registry: Path):
    """-> (path or None, details). The file is hashed and checked against the signed registry before it is ever loaded."""
    try:
        reg = json.loads(registry.read_text())
        seen = hashlib.sha256(path.read_bytes()).hexdigest()
        if not verify(trust("release"), "model-registry", canonical(reg["entry"]), reg["sig"]):
            return None, {"why": "the model registry signature is not valid", "observed_sha256": seen}
        if seen != reg["entry"]["model_sha256"]:
            return None, {"why": "the model file is not the approved one", "observed_sha256": seen, "approved_sha256": reg["entry"]["model_sha256"]}
        return path, {"version": reg["entry"]["version"], "sha256": seen}
    except (OSError, KeyError, ValueError) as e:
        return None, {"why": f"the model or its registry entry could not be read ({type(e).__name__})"}


class Risk(Service):
    def __init__(self):
        super().__init__("risk")
        model, self.model_info = approved_model(self.trust, Path(os.environ.get("VAJRA_MODEL", HOME / "release/vajra_core/model_bundle.joblib")), HOME / "release/registry.json")
        self.emit("model_loaded" if model else "model_rejected", {**self.model_info, "effect": "scoring normally" if model else "every payment is held"})
        self.engine = Engine(self.state, None, model or self.state / "no-model", now)
        self.db = Db(self.state / "decisions.db", """CREATE TABLE IF NOT EXISTS decisions(tx_id TEXT PRIMARY KEY, intent TEXT, signed TEXT, base TEXT);
                                 CREATE TABLE IF NOT EXISTS approvals(tx_id TEXT, approver TEXT, at REAL, PRIMARY KEY(tx_id, approver));""")
        self.lock = threading.RLock()

    def sign_decision(self, intent, decision, rules, score, policy, tenant_policy, approvals=()):
        d = {"decision_id": "DEC-" + uuid.uuid4().hex[:12] + "0", "tx_id": intent["tx_id"], "tenant": intent["tenant"], "intent_digest": intent_digest(intent),
             "decision": decision, "sender_id": intent["sender_id"], "recipient_id": intent["recipient_id"], "asset": intent["asset"],
             "amount_minor": intent["amount_minor"], "risk_score": score, "rules": rules, "approvals": list(approvals),
             "policy_version": policy["version"], "policy_digest": hashlib.sha256(canonical(policy)).hexdigest(),
             "model": self.model_info.get("sha256", "none")[:16], "issued_at_utc": iso(now()), "expires_at_utc": iso(now() + tenant_policy["decision_ttl_sec"]), "issuer": "risk"}
        signed = {"decision": d, "sig": self.key.sign("decision", canonical(d))}
        self.emit("decision_signed", {k: d[k] for k in ("decision_id", "decision", "risk_score", "rules", "approvals", "policy_version", "intent_digest", "expires_at_utc")}
                  | {"signature": signed["sig"]["alg"], "key": signed["sig"]["kid"]}, tx_id=d["tx_id"], tenant=d["tenant"])
        return signed

    def spent_today(self, sender, asset):
        q = "SELECT coalesce(sum(json_extract(intent,'$.amount_minor')),0) FROM decisions WHERE json_extract(intent,'$.sender_id')=? AND json_extract(intent,'$.asset')=? AND json_extract(signed,'$.decision.decision')='ALLOW' AND json_extract(signed,'$.decision.issued_at_utc')>?"
        return self.db.execute(q, (sender, asset, iso(now() - 86400))).fetchone()[0]

    def evaluate(self, intent: dict, g: dict):
        tx, tenant = intent["tx_id"], intent["tenant"]
        with self.lock:
            old = self.db.execute("SELECT intent, signed FROM decisions WHERE tx_id=?", (tx,)).fetchone()
            if old:
                if json.loads(old[0]) != intent:
                    self.emit("intent_conflict", {"why": "same tx_id, different content", "offered_digest": intent_digest(intent), "recorded_digest": intent_digest(json.loads(old[0]))}, tx_id=tx, tenant=tenant)
                    raise HTTPException(409, "this tx_id was already used for a different request")
                return json.loads(old[1])
            policy = g["policy"]["policy"]
            if not verify(self.trust("policy-author"), "policy", canonical(policy), g["policy"]["signature"]) or tenant not in policy["tenants"]:
                raise HTTPException(503, "no valid signed policy for this tenant")
            tp = policy["tenants"][tenant]
            a, amt = intent["asset"], intent["amount_minor"]
            cap = tp["btc_daily_minor" if a == "BTC" else "inr_daily_minor"]
            total = self.spent_today(intent["sender_id"], a) + amt
            extra = [("DAILY_LIMIT", "HOLD", total > cap, f"{money(a, total)} in 24 hours is above the {money(a, cap)} limit"),
                     ("MONITORING_ABSENT", "HOLD", not g["monitor_ok"], "the monitoring heartbeat is missing")]
            core = {k: v for k, v in intent.items() if k != "tenant"}
            out = self.engine.evaluate(core, {"version": f"{policy['name']} v{policy['version']}", **tp}, extra)
            pack = json.loads(self.engine.stored(tx))
            ev = {v["type"]: v["content"] for v in pack["evidence"].values()}
            self.emit("risk_scored", {"risk_score": out["risk_score"], "hold_line": 50, "top_factors": ev["model_score"]["top_factors"], "features": ev["model_score"]["features"],
                                      "baseline": ev["sender_baseline"], "model": self.model_info, "asset": a}, tx_id=tx, tenant=tenant)
            self.emit("policy_checked", {"decision": out["decision"], "policy": ev["policy_rules"]["policy"], "checks": ev["policy_rules"]["checks"]}, tx_id=tx, tenant=tenant)
            self.emit("linked_accounts", ev["linked_accounts"], tx_id=tx, tenant=tenant)
            signed = self.sign_decision(intent, out["decision"], out["triggered_rules"], out["risk_score"], policy, tp)
            self.db.execute("INSERT INTO decisions VALUES(?,?,?,?)", (tx, canonical(intent).decode(), json.dumps(signed), out["decision"]))
            return signed

    def approve(self, tx, u, g):
        with self.lock:
            row = self.db.execute("SELECT intent, signed, base FROM decisions WHERE tx_id=?", (tx,)).fetchone()
            if not row or json.loads(row[0])["tenant"] != u["tenant"]:
                raise HTTPException(404, "no such payment")
            intent, policy = json.loads(row[0]), g["policy"]["policy"]
            tp = policy["tenants"][u["tenant"]]
            why = "it was denied, and a denial cannot be approved" if row[2] == "DENY" else "it is not on hold" if row[2] != "HOLD" else \
                "the sender cannot approve their own payment" if u["id"] == intent["sender_id"] else "the monitoring heartbeat is missing" if not g["monitor_ok"] else None
            if why:
                self.emit("approval_refused", {"by": u["id"], "why": why}, tx_id=tx, tenant=u["tenant"])
                raise HTTPException(409, f"cannot approve: {why}")
            self.db.execute("INSERT OR IGNORE INTO approvals VALUES(?,?,?)", (tx, u["id"], now()))
            who = [r[0] for r in self.db.execute("SELECT approver FROM approvals WHERE tx_id=? ORDER BY at", (tx,))]
            self.emit("approval_recorded", {"by": u["id"], "approvals": who, "needed": tp["approvals_required"], "intent_digest": intent_digest(intent)}, tx_id=tx, tenant=u["tenant"])
            if len(who) >= tp["approvals_required"]:
                old = json.loads(row[1])["decision"]
                signed = self.sign_decision(intent, "ALLOW", old["rules"], old["risk_score"], policy, tp, who)
                self.db.execute("UPDATE decisions SET signed=? WHERE tx_id=?", (json.dumps(signed), tx))
                return signed
            return json.loads(row[1])

    def seed(self, sender, device):
        """A synthetic customer history: the demo history under a new name, ending yesterday."""
        with open(HOME / "release/vajra_core/demo_history.csv", newline="") as f:
            rows = list(csv.DictReader(f))
        at = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        shift = time.time() - 86400 - max(at(r["created_at_utc"]) for r in rows)
        with self.engine.lock, self.engine.db:
            for r in sorted(rows, key=lambda r: r["created_at_utc"]):
                t = at(r["created_at_utc"]) + shift
                raw = {**{k: r[k] for k in DIGEST_FIELDS}, "tx_id": f"{r['tx_id']}-{sender}", "request_id": f"{r['request_id']}-{sender}", "sender_id": sender, "device_id": device,
                       "amount_minor": int(r["amount_minor"]), "created_at_utc": iso(t), "expires_at_utc": iso(t + 300)}
                raw["request_digest"] = request_digest(raw)
                self.engine.db.execute("INSERT INTO payments(tx_id, sender_id, received, raw, digest, decision) VALUES(?,?,?,?,?,'ALLOW')",
                                       (raw["tx_id"], sender, t, json.dumps(raw), raw["request_digest"]))
                self.engine._remember(clean(raw, t), "ALLOW")
        return len(rows)


def build(r: Risk):
    app = make_app(r, "VAJRA risk")

    @app.get("/health")
    def health():
        return {"status": "ok" if r.engine.model else "degraded", "service": "risk"}

    @app.post("/v1/evaluate")
    def evaluate(b: Evaluate, request: Request):
        g = r.gate(request, bearer(request), only=PAY_NODES)
        intent, u = b.intent.model_dump(), g["user"]
        if not u or u["id"] != intent["sender_id"] or u["tenant"] != intent["tenant"] or u["session"] != intent["session_id"]:
            r.emit("access_denied", {"what": "/v1/evaluate", "why": g["token_error"] or "the session does not belong to the sender", "claimed_sender": intent["sender_id"], "verified_user": u and u["id"]}, tx_id=intent["tx_id"], tenant=intent["tenant"])
            raise HTTPException(403, "the session does not belong to the sender")
        return r.evaluate(intent, g)

    @app.post("/v1/approve")
    def approve(b: Approve, request: Request):
        g = r.gate(request, bearer(request), only=PAY_NODES)
        u = r.user(request, bearer(request), "approver")
        return r.approve(b.tx_id, u, g)

    @app.post("/v1/seed")
    def seed(b: Seed, request: Request):
        r.gate(request, only=("deployer",))
        return {"rows": r.seed(b.sender_id, b.device_id)}
    return app


def main():
    r = Risk()
    log.info("risk ready")
    r.serve(build(r))


if __name__ == "__main__":
    main()
