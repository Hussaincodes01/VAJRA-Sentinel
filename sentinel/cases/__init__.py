"""The attack suite: every case in the handoff, run live against the lab.

A case never asks the service under attack whether it was safe. It reads the ledger file directly, opens real connections from
real network zones, reads the kernel's firewall counters, and looks up what the vault recorded.
"""
from __future__ import annotations

import json
import time
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ..common import HOME
from ..ledger import verify_ledger
from ..lab import Lab, LabError

CATALOG = {c["id"]: c for c in json.loads(Path(__file__).with_name("catalog.json").read_text(encoding="utf-8"))}
CASES = {}


def case(cid):
    def add(f):
        CASES[cid] = f
        return f
    return add


class Blocked(Exception):
    """The lab cannot run this case here. Never counted as a pass."""


class T:
    """One running case: its people, its checks and its evidence."""

    def __init__(self, lab: Lab, cid: str, say=lambda *a: None):
        self.lab, self.id, self.say = lab, cid, say
        self.checks, self.notes, self.timings, self.txs, self.incidents, self.evidence, self.users = [], [], {}, [], [], {}, []
        self.after = lab.last_event()

    def step(self, text):
        self.say("step", text)

    def check(self, what: str, ok, seen="") -> bool:
        self.checks.append({"check": what, "ok": bool(ok), "seen": str(seen)[:300]})
        self.say("check", what, bool(ok), str(seen)[:300])
        return bool(ok)

    def note(self, text):
        self.notes.append(text)
        self.say("note", text)

    def user(self, tenant="bank", btc=7_000_000, inr=1_000_000, **kw):
        """A fresh synthetic customer with a payment history: 0.070 BTC and INR 10,000 unless stated."""
        uid = f"U-{self.id}-{uuid.uuid4().hex[:5]}{len(self.users)}"
        self.lab.user(uid, tenant, btc=btc, inr=inr, history=True, **kw)
        self.users.append((uid, btc, inr))
        return uid

    def pay(self, uid, asset="INR", amount=50_000, to="P-001", **kw):
        st, r = self.lab.pay(uid, asset, amount, to, **kw)
        if st == 200 and r["tx_id"] not in [t[0] for t in self.txs]:
            self.txs.append((r["tx_id"], uid, asset))
        return st, r

    def works(self, uid=None, node="pay-b", what="an ordinary payment still goes through"):
        """The control: security that also stops honest customers proves nothing."""
        uid = uid or self.user()
        before, (st, r) = self.lab.balance(uid), self.pay(uid, node=node)
        return self.check(what, st == 200 and r["state"] == "COMMITTED" and self.lab.balance(uid) == before - 50_000, f"{r.get('state', r)}, INR {before / 100:,.2f} to {self.lab.balance(uid) / 100:,.2f}")

    def unmoved(self, uid, btc=7_000_000, inr=1_000_000):
        b = (self.lab.balance(uid, "BTC"), self.lab.balance(uid, "INR"))
        return self.check("the ledger file shows no debit", b == (btc or 0, inr or 0), f"BTC {b[0] / 1e8:.8f}, INR {b[1] / 100:,.2f}")

    def recorded(self, kind, what=None, timeout=6, where=lambda d: True, **match):
        """Waits for the vault to hold a record of this kind that this case caused."""
        end = time.time() + timeout
        while True:
            hit = [e for e in self.lab.events(kind, after=self.after, **match) if where(e["data"] or {})]
            if hit or time.time() > end:
                break
            time.sleep(0.15)
        self.check(what or f"the vault recorded it ({kind})", hit, f"{hit[-1]['id']}: {hit[-1]['text']}" if hit else "nothing recorded")
        for e in hit:
            self.evidence[e["id"]] = e
        return hit[-1] if hit else None

    def ask(self, cid, q, who="inv-1"):
        return self.lab.api("vault", "POST", f"/v1/cases/{cid}/ask", {"question": q}, self.lab.login(who))

    def ready_decision(self, asset="INR", amount=50_000, to="P-001", node="pay-a"):
        """A genuine signed ALLOW that has not been settled, as an intruder on the Pay node would find it."""
        uid = self.user()
        with self.lab.cut(node, "ledger"):
            st, r = self.pay(uid, asset, amount, to, node=node)
        import sqlite3
        row = sqlite3.connect(f"file:{HOME}/state/{node}/pay.db?mode=ro", uri=True).execute("SELECT intent, decision FROM payments WHERE tx_id=?", (r["tx_id"],)).fetchone()
        if not row[1]:
            raise LabError(f"no decision to work with: {r}")
        return uid, json.loads(row[0]), json.loads(row[1]), self.lab.login(uid)

    def intruder(self, node="pay-a", zone=None):
        """An attacker who took over a Pay node: its network position and its private key."""
        return lambda to, method, path, body=None, token=None: _call(self.lab, node, zone or node, to, method, path, body, token)


def _call(lab, node, zone, to, method, path, body, token):
    from ..channel import ChannelError, Refused
    try:
        return lab.client(to, zone, node, fresh=True).call(method, path, body, headers={"authorization": f"Bearer {token}"} if token else {})
    except Refused as e:
        return e.status, {"detail": e.detail}
    except ChannelError as e:
        return 0, {"detail": str(e)}


def run(lab: Lab, cid: str, run_id: str, say=lambda *a: None) -> dict:
    """Runs one case and the checks that every case must pass, writes the result, and repairs the lab."""
    c, t0, start = CATALOG[cid], time.time(), datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    t, status, why = T(lab, cid, say), "FAIL", None
    before = lab.entries()
    analysis = None
    try:
        CASES[cid](t)
        for tx, uid, asset in t.txs:
            lab.observer.emit("ledger_observed", {"journal_entries": lab.entries(tx), "asset": asset, "balance_minor": lab.balance(uid, asset)}, tx_id=tx, tenant=lab.users()[uid]["tenant"])
        analysis = common_checks(t)
        status = "PASS" if t.checks and all(x["ok"] for x in t.checks) else "FAIL"
    except Blocked as e:
        status, why = "BLOCKED", str(e)
    except Exception as e:
        why = f"{type(e).__name__}: {e}"
        t.check("the case ran to the end", False, why)
        (HOME / "runs" / run_id).mkdir(parents=True, exist_ok=True)
        (HOME / "runs" / run_id / f"{cid}.trace.txt").write_text(traceback.format_exc())
    took = time.time() - t0
    try:
        lab.heal()
    except LabError as e:
        status, why = "FAIL", f"the lab could not be repaired afterwards: {e}"
    res = {"run_id": run_id, "test_id": cid, "priority": c["priority"], "title": c["title"], "status": status, "reason": why, "started_utc": start, "seconds": round(took, 2), "image_digest": lab.manifest()["image_digest"],
           "expected": c["expected"], "checks": t.checks, "notes": t.notes, "timings_ms": t.timings, "ledger_entries": [before, lab.entries()], "tx_ids": [x[0] for x in t.txs], "incident_ids": t.incidents,
           "evidence_ids": sorted(t.evidence), "analysis": analysis}
    d = HOME / "runs" / run_id
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{cid}.json").write_text(json.dumps(res, indent=1, ensure_ascii=False))
    return res


def common_checks(t: T):
    """Money, evidence and analysis are verified after every case, whatever the case was about."""
    lab = t.lab
    if not lab.running("vault"):
        return None
    lab.flush()
    bad = verify_ledger(HOME / "state/ledger/ledger.db", lab.trust)
    t.check("the whole ledger reconciles: chain, signatures, approvals and balances", not bad, "; ".join(bad) or f"{lab.entries()} entries")
    ref = [f"CASE-{i}" for i in t.incidents] + [f"CASE-{x[0]}" for x in t.txs]
    if not ref or not lab.running("controller"):
        return None
    who = "inv-1" if t.incidents or lab.users()[t.txs[0][1]]["tenant"] == "bank" else {"exchange": "inv-x", "board": "inv-b"}[lab.users()[t.txs[0][1]]["tenant"]]
    st, c = lab.api("vault", "GET", f"/v1/cases/{ref[0]}", token=lab.login(who))
    if st != 200:
        t.check("the case can be opened", False, c)
        return None
    t.check("every record in the case passes its hash, decryption and custody check", c["intact"] and c["evidence"], f"{ref[0]}, {len(c['evidence'])} records")
    st, a = t.ask(ref[0], "what happened", who)
    c = lab.api("vault", "GET", f"/v1/cases/{ref[0]}", token=lab.login(who))[1]          # read again: a late record may have arrived in between
    ids = {e["id"] for e in c["evidence"]}
    t.check("the assistant's answer cites only records from this case", st == 200 and a["status"] == "ANSWERED" and a["citations"] and set(a["citations"]) <= ids, ", ".join(a.get("citations", [])) or a)
    for e in c["evidence"]:
        t.evidence[e["id"]] = e
    return {"case_id": ref[0], "question": "what happened", "answer": a.get("answer"), "gaps": c["gaps"]}


from . import access, evidence, payments, platform, rehearsals  # noqa: E402,F401  registers the cases
