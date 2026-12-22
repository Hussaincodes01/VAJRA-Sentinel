"""Integrated incidents: the three from the handoff and the three modelled on public incident reports.

They reproduce failure classes in a synthetic lab. They are not reconstructions of what happened at any real institution.
"""
import json
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from features import request_digest
from forensics import canonical

from ..common import HOME, load_keys
from ..ledger import verify_ledger
from ..pqc import SigningKey
from . import CASES, T, case
from .payments import LEDGER, settle
from .platform import compromise, isolated


@case("E2E-01")
def payment_compromise(t: T):
    for c, text in (("PAY-01", "A payment far above the limit is attempted"), ("BR-04", "A signed decision is altered in transit"), ("LED-01", "An approved payment is replayed"), ("EV-01", "The evidence itself is attacked")):
        t.step(text)
        CASES[c](t)


@case("E2E-02")
def node_isolation(t: T):
    for c, text in (("NODE-05", "A node tries to call out"), ("NODE-02", "Services try to move sideways"), ("AUTH-02", "A session is revoked"), ("EV-02", "An intruder deletes a node's own log"), ("NODE-01", "One node is declared compromised")):
        t.step(text)
        CASES[c](t)


@case("E2E-03")
def dependency_loss(t: T):
    for c, text in (("BR-05", "The decision service disappears"), ("REC-01", "Pay crashes in the middle of a payment"), ("REC-04", "A node is rebuilt badly, then properly"), ("REC-05", "The same incident happens again")):
        t.step(text)
        CASES[c](t)
    t.step("The controller hangs")
    t.lab.rebuild("pay-a")
    t.lab.release("pay-a")
    CASES["CTRL-05"](t)


@case("REH-A")
def exchange(t: T):
    """Untrusted signing authority. An intruder holds an application's identity and asks for withdrawals nobody approved."""
    t.step("Normal business: a customer withdraws 0.001 BTC")
    uid = t.user("exchange")
    st, r = t.pay(uid, "BTC", 100_000, "B-001", node="pay-a")
    t.check("the genuine withdrawal commits: 0.070 to 0.069 BTC", r["state"] == "COMMITTED" and t.lab.balance(uid, "BTC") == 6_900_000)
    t.step("The intruder takes over pay-a, with its private key, and drains the hot wallet")
    tok = t.lab.login(uid)
    intent = json.loads(sqlite3.connect(f"file:{HOME}/state/pay-a/pay.db?mode=ro", uri=True).execute("SELECT intent FROM payments WHERE tx_id=?", (r["tx_id"],)).fetchone()[0])
    steal = {**intent, "tx_id": f"TX-DRAIN-{t.after}", "request_id": f"RQ-DRAIN-{t.after}", "amount_minor": 5_000_000, "recipient_id": "C-001"}
    steal["request_digest"] = request_digest(steal)
    from ..risk import intent_digest
    d = {"decision_id": "DEC-FAKE1", "tx_id": steal["tx_id"], "tenant": "exchange", "intent_digest": intent_digest(steal), "decision": "ALLOW", "sender_id": uid, "recipient_id": "C-001", "asset": "BTC", "amount_minor": 5_000_000,
         "approvals": ["admin-1", "admin-2"], "policy_version": t.lab.status()["policy"]["version"], "expires_at_utc": "2099-01-01T00:00:00.000Z"}
    for who, key in (("the stolen node key", load_keys("pay-a")[0]), ("a key of the intruder's own", SigningKey())):
        st, x = settle(t, steal, {"decision": d, "sig": key.sign("decision", canonical(d))}, tok)
        t.check(f"a withdrawal approved with {who} is refused: that key has no authority to approve", x.get("failed_checks") == ["DECISION_SIGNED_BY_RISK"], x)
    st, x = t.intruder()("risk", "POST", "/v1/evaluate", {"intent": steal}, tok)
    t.check("asking the real decision service gets a real answer: no", st == 200 and x["decision"]["decision"] != "ALLOW", x.get("decision", {}).get("rules", x))
    t.check("the wallet still holds 0.069 BTC", t.lab.balance(uid, "BTC") == 6_900_000)
    t.step("The controller isolates the node")
    inc = compromise(t, "unauthorised decision authority used from pay-a")
    isolated(t, inc)
    t.step("Business continues on the healthy node")
    t.works(t.user("exchange"))
    t.recorded("settlement_refused", tx_id=steal["tx_id"])
    t.lab.flush()
    st, a = t.ask(f"CASE-{inc}", "how was the node contained?")
    t.check("the case explains the containment and links the refused withdrawal", a["status"] == "ANSWERED" and any(e["kind"] == "settlement_refused" for e in t.lab.api("vault", "GET", f"/v1/cases/CASE-{inc}", token=t.lab.login("inv-1"))[1]["evidence"]), a["answer"][:200])


@case("REH-B")
def cloud(t: T):
    """Suspicious activity in one cloud workload. Contain it without taking the bank offline."""
    t.step("A process that does not belong there starts on pay-a")
    CASES["NODE-03"](t)
    inc = t.incidents[0]
    t.step("Customers keep paying on the healthy node")
    t.works()
    t.step("The decision service is lost too: payments wait, they are not waved through")
    uid = t.user()
    with t.lab.cut("pay-b", "risk"):
        r = t.pay(uid)[1]
        t.check("the payment is pending and nothing was debited", r["state"] == "PENDING" and t.lab.balance(uid) == 1_000_000, r["note"])
    t.step("The node is rebuilt from the signed image and released by two people")
    t.lab.rebuild("pay-a")
    out = t.lab.release("pay-a")
    t.check("every release check passed", out["released"] and all(out["checks"].values()), out["checks"])
    t.works(node="pay-a", what="the rebuilt node takes payments")
    t.lab.flush()
    st, a = t.ask(f"CASE-{inc}", "who attacked us?")
    t.check("asked who did it, the assistant says the evidence does not show that", a["status"] == "INSUFFICIENT_EVIDENCE", a.get("reason"))
    st, a = t.ask(f"CASE-{inc}", "who approved the release?")
    t.check("asked who approved the release, it cites the record", a["status"] == "ANSWERED" and "admin-1" in a["answer"], a["answer"])


@case("REH-C")
def board(t: T):
    """Settlement integrity: an approval screen is not enough, so the ledger itself demands matching, bound approvals."""
    uid = t.user("board")
    t.step("Normal business: INR 500")
    r = t.pay(uid)[1]
    t.check("it settles once: INR 10,000 to 9,500", r["state"] == "COMMITTED" and t.lab.balance(uid) == 950_000)
    t.step("INR 7,000 to a new payee, above the INR 5,000 ceiling")
    held = t.pay(uid, amount=700_000, to="P-777")[1]
    t.check("it is held and nothing is debited", held["state"] == "HELD" and t.lab.balance(uid) == 950_000, held["note"])
    a1, a2, out = (f"appr-{t.after}-{i}" for i in (1, 2, 3))
    t.lab.user(a1, "board", "approver")
    t.lab.user(a2, "board", "approver")
    t.lab.user(out, "bank", "approver")
    ok = lambda who: t.lab.api("pay-b", "POST", f"/v1/payments/{held['tx_id']}/approve", None, t.lab.login(who))
    t.check("an approver from another organisation is refused", ok(out)[0] == 404)
    ok(a1)
    st, x = ok(a1)
    t.check("one approver, even twice, is not enough", x["state"] == "HELD" and t.lab.entries(held["tx_id"]) == 0, x["state"])
    t.step("The approval system is bypassed: a debit is sent straight to the ledger")
    row = sqlite3.connect(f"file:{HOME}/state/pay-b/pay.db?mode=ro", uri=True).execute("SELECT intent, decision FROM payments WHERE tx_id=?", (held["tx_id"],)).fetchone()
    intent, dec = map(json.loads, row)
    st, y = settle(t, intent, dec, t.lab.login(uid))
    t.check("the genuine HOLD decision cannot be used as an approval", {"DECISION_IS_ALLOW", "ABOVE_CEILING_HAS_APPROVALS"} <= set(y["failed_checks"]), y["failed_checks"])
    fake = {**dec["decision"], "decision": "ALLOW", "approvals": [a1, a2]}
    st, y = settle(t, intent, {"decision": fake, "sig": dec["sig"]}, t.lab.login(uid))
    t.check("nor can one with the approvals written in by hand", "DECISION_SIGNED_BY_RISK" in y["failed_checks"], y["failed_checks"])
    t.check("the balance is still INR 9,500", t.lab.balance(uid) == 950_000)
    t.step("The second approver signs off properly")
    st, x = ok(a2)
    t.check("two different approvers release exactly this payment", x["state"] == "COMMITTED" and t.lab.balance(uid) == 250_000 and t.lab.entries(held["tx_id"]) == 1, x["state"])
    t.step("A debit with no approval is planted in a copy of the ledger")
    with tempfile.TemporaryDirectory() as d:
        copy = Path(d) / "ledger.db"
        shutil.copy2(LEDGER, copy)
        with sqlite3.connect(copy) as db:
            db.execute("UPDATE accounts SET balance=balance-100000 WHERE owner=? AND asset='INR'", (uid,))
        found = verify_ledger(copy, t.lab.trust)
        t.check("reconciliation finds the exact account", any(uid in f for f in found), found)
    t.check("the real ledger reconciles", not verify_ledger(LEDGER, t.lab.trust))
    t.step("The payment is corrected with a new entry, never by rewriting history")
    st, z = t.lab.client("ledger", "pay-b", "pay-b", fresh=True).call("POST", "/v1/compensate", {"tx_id": held["tx_id"], "reason": "returned after review"}, headers={"authorization": f"Bearer {t.lab.login('admin-1')}"})
    t.check("the money is back, and both entries remain", st == 200 and t.lab.balance(uid) == 950_000 and t.lab.entries(held["tx_id"]) == 1 and t.lab.entries(f"REV-{held['tx_id']}") == 1, z)
    t.recorded("compensated", tx_id=held["tx_id"])
