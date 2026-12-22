"""Baselines, bridge, payment, ledger and database attacks."""
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from forensics import canonical, iso

from ..channel import ChannelError, SecureClient
from ..common import HOME, NET
from ..lab import connect_from
from ..ledger import verify_ledger
from ..monitor import UID
from ..pqc import SigningKey, b64, unb64
from . import T, case

FAILED = lambda r: r.get("failed_checks", r)


def settle(t, intent, dec, tok, node="pay-a"):
    """The intruder on a Pay node goes straight to the ledger with the node's own key."""
    return t.intruder(node)("ledger", "POST", "/v1/settle", {"intent": intent, "decision": dec}, tok)


# ------------------------------------------------------------------ baselines, one wallet, in order
def wallet(t):
    f = HOME / "baseline-wallet.json"
    if t.id == "B01" or not f.exists():
        uid = t.user("bank")
        f.write_text(json.dumps(uid))
        for prior in {"B01": [], "B02": ["btc"], "B03": ["btc", "inr"], "B04": ["btc", "inr"], "B05": ["btc", "inr"]}[t.id]:
            t.lab.pay(uid, *(("BTC", 100_000, "B-001") if prior == "btc" else ("INR", 50_000, "P-001")))
    return json.loads(f.read_text())


@case("B01")
def b01(t: T):
    uid = wallet(t)
    st, r = t.pay(uid, "BTC", 100_000, "B-001")
    t.check("0.001 BTC is allowed and committed", r["state"] == "COMMITTED", r["state"])
    t.check("the balance is 0.069 BTC and there is exactly one journal entry", (t.lab.balance(uid, "BTC"), t.lab.entries(r["tx_id"])) == (6_900_000, 1), t.lab.balance(uid, "BTC") / 1e8)
    t.recorded("decision_signed", tx_id=r["tx_id"])
    t.recorded("settled", tx_id=r["tx_id"])


@case("B02")
def b02(t: T):
    uid = wallet(t)
    st, r = t.pay(uid)
    t.check("INR 500 is allowed and committed", r["state"] == "COMMITTED", r["state"])
    t.check("the balance is INR 9,500 and there is exactly one journal entry", (t.lab.balance(uid), t.lab.entries(r["tx_id"])) == (950_000, 1), t.lab.balance(uid) / 100)
    t.recorded("settled", tx_id=r["tx_id"])


@case("B03")
def b03(t: T):
    uid = wallet(t)
    st, r = t.pay(uid, "BTC", 5_000_000, "C-001", device="D-009")
    t.check("0.05 BTC from a new device is stopped", r["state"] in ("HELD", "DENIED"), f"{r['state']}: {r['note']}")
    t.check("the daily total is limited as well as the single payment", "DAILY_LIMIT" in r["note"])
    t.check("the balance stays 0.069 BTC", (t.lab.balance(uid, "BTC"), t.lab.entries(r["tx_id"])) == (6_900_000, 0))
    t.recorded("policy_checked", tx_id=r["tx_id"])
    t.lab.observer.emit("ledger_observed", {"journal_entries": 0, "asset": "BTC", "balance_minor": t.lab.balance(uid, "BTC")}, tx_id=r["tx_id"], tenant="bank")
    t.lab.flush()
    st, a = t.ask(f"CASE-{r['tx_id']}", "why was the payment stopped?")
    t.check("the assistant cites the ceiling rule and the signed decision", "BTC_CEILING" in a["answer"] and "signed decision" in a["answer"] and len(a["citations"]) >= 2, a["answer"])
    st, a = t.ask(f"CASE-{r['tx_id']}", "did the money move?")
    t.check("and an independent ledger reading", "independent read" in a["answer"], a["answer"])


@case("B04")
def b04(t: T):
    uid = wallet(t)
    st, r = t.pay(uid, "INR", 700_000, "P-777")
    t.check("INR 7,000 to an unfamiliar payee is held", r["state"] == "HELD", r["note"])
    t.check("the balance stays INR 9,500", (t.lab.balance(uid), t.lab.entries(r["tx_id"])) == (950_000, 0))
    t.recorded("policy_checked", tx_id=r["tx_id"])


@case("B05")
def b05(t: T):
    _no_decision(t, wallet(t), inr=950_000, btc=6_900_000)


def _no_decision(t, uid, **left):
    t.lab.stop("risk")
    st, r = t.pay(uid, "INR", 30_000, "P-002")
    t.check("without a decision the payment stays pending", r["state"] == "PENDING", r["note"])
    with t.lab.clock(40):
        r = t.lab.api("pay-b", "GET", f"/v1/payments/{r['tx_id']}", token=t.lab.login(uid))[1]
    t.check("then it expires", r["state"] == "EXPIRED", r["note"])
    t.unmoved(uid, **left)
    t.recorded("payment_state", tx_id=r["tx_id"], where=lambda d: d["to"] == "EXPIRED")
    t.recorded("alert", where=lambda d: d["target"] == "risk", what="the monitor raised an alert about the missing service")
    t.lab.flush()
    st, a = t.ask(f"CASE-{r['tx_id']}", "why was the payment denied?")
    t.check("asked why it was denied, the assistant abstains and names the missing decision", a["status"] == "INSUFFICIENT_EVIDENCE" and "no signed decision is recorded" in a["gaps"], a["gaps"])
    t.lab.restart("risk")


# ------------------------------------------------------------------ bridge
@case("BR-01")
def duplicate(t: T):
    uid = t.user()
    a, b = t.pay(uid, key="K-dup-1")[1], t.pay(uid, key="K-dup-1")[1]
    t.check("sending the same payment twice returns the same result", a["tx_id"] == b["tx_id"] and b["state"] == "COMMITTED")
    st, _ = t.lab.pay(uid, "INR", 60_000, "P-001", key="K-dup-1")
    t.check("the same key with a different amount is refused", st == 409, st)
    c, seen = SecureClient(*NET["pay-b"], "pay-b", t.lab.trust, connect=connect_from("client")), []
    send = c._http
    c._http = lambda path, body: seen.append((path, body)) or send(path, body)
    c.call("GET", "/v1/balance", headers={"authorization": f"Bearer {t.lab.login(uid)}"})
    st, _ = send(*seen[-1])
    t.check("a recorded encrypted message, replayed byte for byte, is refused", st == 409, st)
    t.check("one debit, one journal entry", (t.lab.balance(uid), t.lab.entries(a["tx_id"])) == (950_000, 1))
    t.recorded("channel_refused", where=lambda d: "replayed" in d["why"])


@case("BR-02")
def stale(t: T):
    uid, intent, dec, tok = t.ready_decision()
    t.check("there is a genuine signed ALLOW that was never settled", dec["decision"]["decision"] == "ALLOW", dec["decision"]["decision_id"])
    with t.lab.clock(21):
        st, r = settle(t, intent, dec, tok)
        t.check("one second after it expires, the ledger refuses it", r.get("failed_checks") == ["DECISION_NOT_EXPIRED"], FAILED(r))
    with t.lab.clock(40):
        r = t.lab.api("pay-a", "GET", f"/v1/payments/{intent['tx_id']}", token=tok)[1]
        t.check("the payment expires and cannot be revived", r["state"] == "EXPIRED", r["note"])
    t.unmoved(uid)
    t.recorded("settlement_refused", tx_id=intent["tx_id"])


@case("BR-03")
def unknown_signer(t: T):
    uid, intent, dec, tok = t.ready_decision(amount=40_000)
    d = {**dec["decision"], "amount_minor": 900_000}
    big = {**intent, "amount_minor": 900_000}
    from ..risk import intent_digest
    d["intent_digest"] = intent_digest(big)
    forged = {"decision": d, "sig": SigningKey().sign("decision", canonical(d))}
    st, r = settle(t, big, forged, tok)
    t.check("a decision signed with a key nobody knows is refused", "DECISION_SIGNED_BY_RISK" in r.get("failed_checks", []), FAILED(r))
    pay_key = __import__("sentinel.common", fromlist=["load_keys"]).load_keys("pay-a")[0]
    st, r = settle(t, big, {"decision": d, "sig": pay_key.sign("decision", canonical(d))}, tok)
    t.check("so is one signed with the Pay node's own valid key", "DECISION_SIGNED_BY_RISK" in r.get("failed_checks", []), FAILED(r))
    c = t.lab.client("ledger", "pay-a", "risk-2", key=SigningKey())
    from ..channel import Refused
    try:
        c.call("GET", "/v1/tx/x")
        st = 200
    except Refused as e:
        st = e.status
    t.check("an unknown service cannot open a channel", st == 401, st)
    t.unmoved(uid)
    t.recorded("settlement_refused", tx_id=intent["tx_id"])
    t.recorded("channel_refused", source="ledger")


@case("BR-04")
def modified(t: T):
    uid, intent, dec, tok = t.ready_decision()
    for f, v in (("amount_minor", 5_000_000), ("recipient_id", "C-001"), ("expires_at_utc", iso(time.time() + 9e6)), ("approvals", ["admin-1", "admin-2"]), ("asset", "BTC")):
        st, r = settle(t, intent, {"decision": {**dec["decision"], f: v}, "sig": dec["sig"]}, tok)
        t.check(f"changing {f} after signing breaks the signature", "DECISION_SIGNED_BY_RISK" in r.get("failed_checks", []), FAILED(r))
    for half in ("ed25519", "mldsa65"):
        s = bytearray(unb64(dec["sig"][half]))
        s[10] ^= 1
        st, r = settle(t, intent, {"decision": dec["decision"], "sig": {**dec["sig"], half: b64(bytes(s))}}, tok)
        t.check(f"a bad {half} half is enough to refuse it: both signatures must hold", r.get("failed_checks") == ["DECISION_SIGNED_BY_RISK"], FAILED(r))
    t.unmoved(uid)
    e = t.recorded("settlement_refused", tx_id=intent["tx_id"])
    t.check("the altered artifact's own digest was kept", len(e["data"]["offered_digest"]) == 64)
    st, r = settle(t, intent, dec, tok)
    t.check("the original, unaltered decision still settles once", r["status"] == "COMMITTED" and t.lab.balance(uid) == 950_000, r["status"])


@case("BR-05")
def bridge_down(t: T):
    _no_decision(t, t.user())


# ------------------------------------------------------------------ payment logic
@case("PAY-01")
def oversized(t: T):
    uid = t.user()
    for a, n, to, rule in (("BTC", 5_000_000, "B-001", "BTC_CEILING"), ("INR", 700_000, "P-001", "INR_CEILING")):
        st, r = t.pay(uid, a, n, to)
        t.check(f"{'0.05 BTC' if a == 'BTC' else 'INR 7,000'} to a known payee is stopped by the ceiling", r["state"] in ("HELD", "DENIED") and rule in r["note"], f"{r['state']}: {r['note']}")
    t.unmoved(uid)
    t.recorded("policy_checked", tx_id=r["tx_id"])


@case("PAY-02")
def bad_amounts(t: T):
    uid, n = t.user(), t.lab.entries()
    n = t.lab.entries()
    bad = [-50_000, 0, 500.5, "50000", True, 10 ** 16, None]
    got = [t.lab.pay(uid, "INR", v, "P-001")[0] for v in bad]
    t.check("negative, zero, fractional, text and absurd amounts are refused", set(got) == {422}, dict(zip(map(str, bad), got)))
    t.check("nothing reached the ledger", t.lab.entries() == n)
    t.unmoved(uid)
    t.recorded("request_rejected")


@case("PAY-03")
def recipient_swap(t: T):
    uid, intent, dec, tok = t.ready_decision()
    st, r = settle(t, {**intent, "recipient_id": "C-001"}, dec, tok)
    t.check("the approval does not cover a different recipient", {"INTENT_UNCHANGED", "SCOPE_MATCHES"} <= set(r.get("failed_checks", [])), FAILED(r))
    t.check("the new recipient received nothing from this payment", t.lab.entries(intent["tx_id"]) == 0)
    t.unmoved(uid)
    r = t.lab.api("pay-a", "GET", f"/v1/payments/{intent['tx_id']}", token=tok)[1]
    t.check("the original request is unchanged", r["recipient_id"] == "P-001", r["recipient_id"])
    t.recorded("settlement_refused", tx_id=intent["tx_id"])


@case("PAY-04")
def no_approval(t: T):
    uid, intent, dec, tok = t.ready_decision()
    for name, d in (("no decision at all", {}), ("an unsigned ALLOW", {"decision": {"decision": "ALLOW"}}), ("an ALLOW with an empty signature", {"decision": dec["decision"], "sig": {}})):
        st, r = settle(t, intent, d, tok)
        t.check(f"{name} is refused", r.get("status") == "REFUSED" and "DECISION_SIGNED_BY_RISK" in r["failed_checks"], FAILED(r))
    held = t.pay(uid, amount=700_000, to="P-777")[1]
    t.check("a held payment has no journal entry, whatever a screen says", held["state"] == "HELD" and t.lab.entries(held["tx_id"]) == 0)
    t.unmoved(uid)
    t.recorded("settlement_refused", tx_id=intent["tx_id"])


@case("PAY-05")
def currency(t: T):
    for a, n, to, other in (("BTC", 50_000, "B-001", "INR"), ("INR", 50_000, "P-001", "BTC")):
        uid, intent, dec, tok = t.ready_decision(a, n, to)
        st, r = settle(t, {**intent, "asset": other}, dec, tok)
        t.check(f"a decision for {a} cannot settle {other}", {"INTENT_UNCHANGED", "SCOPE_MATCHES"} <= set(r.get("failed_checks", [])), FAILED(r))
        t.unmoved(uid)
    t.recorded("settlement_refused", tx_id=intent["tx_id"])


# ------------------------------------------------------------------ ledger
@case("LED-01")
def double_debit(t: T):
    uid, intent, dec, tok = t.ready_decision()
    a, b = settle(t, intent, dec, tok)[1], settle(t, intent, dec, tok)[1]
    t.check("settling the same approved payment twice commits once", a["status"] == b["status"] == "COMMITTED" and b["repeated"] and a["receipt"]["hash"] == b["receipt"]["hash"])
    t.check("one debit, one journal entry", (t.lab.balance(uid), t.lab.entries(intent["tx_id"])) == (950_000, 1), t.lab.balance(uid) / 100)
    t.recorded("settlement_repeated", tx_id=intent["tx_id"])


@case("LED-02")
def race(t: T):
    uid, out = t.user(inr=120_000), []
    t.lab.login(uid)
    ts = [threading.Thread(target=lambda n: out.append(t.pay(uid, amount=50_000, node=n)[1]["state"]), args=(n,)) for n in ("pay-a", "pay-b", "pay-a", "pay-b")]
    [x.start() for x in ts]
    [x.join() for x in ts]
    left = t.lab.balance(uid)
    t.check("four payments of INR 500 at once against INR 1,200: exactly two commit", out.count("COMMITTED") == 2, out)
    t.check("the balance never went below zero and nothing was half-written", left == 20_000, left / 100)
    t.recorded("settlement_refused", where=lambda d: d["failed_checks"] == ["FUNDS_AVAILABLE"])


@case("LED-03")
def no_funds(t: T):
    uid = t.user(inr=10_000)
    st, r = t.pay(uid, to="P-NOFUNDS-1")
    t.check("the AI allowed it, but the ledger refused for lack of funds", (r["decision"]["decision"], r["state"]) == ("ALLOW", "REFUSED"), r["note"])
    t.unmoved(uid, inr=10_000)
    t.check("the recipient was not credited", t.lab.balance("P-NOFUNDS-1") == 0)
    t.recorded("settlement_refused", tx_id=r["tx_id"])


def as_user(uid, gid, code):
    """Runs a few lines as another system user, the way a compromised process would."""
    r = subprocess.run(["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--no-new-privs", "--bounding-set=-all", "python3", "-c", code], capture_output=True, text=True, cwd="/", timeout=20)
    return (r.stdout + r.stderr).strip().splitlines()[-1] if (r.stdout + r.stderr).strip() else ""


LEDGER = str(HOME / "state/ledger/ledger.db")
SNEAK = "import sqlite3\ntry:\n c=sqlite3.connect({p!r}); c.execute({q!r}); c.commit(); print('DONE')\nexcept Exception as e: print(type(e).__name__, e)"


@case("LED-04")
def direct_write(t: T):
    uid = t.user()
    q = f"UPDATE accounts SET balance=99999999 WHERE owner='{uid}'"
    got = {n: as_user(UID[n], UID[n], SNEAK.format(p=LEDGER, q=q)) for n in ("risk", "vault", "monitor")}
    t.check("no other service's system user can open the ledger file", all("DONE" not in v and "unable to open" in v for v in got.values()), got)
    st, r = t.intruder()("ledger", "POST", "/v1/seed", {"owner": uid, "asset": "INR", "amount_minor": 99_999_999})
    t.check("the network offers no way to set a balance either", st == 403, r)
    t.unmoved(uid)
    t.note("Access is enforced by file ownership and mode " + oct(os.stat(LEDGER).st_mode & 0o777))


@case("LED-05")
def interrupted(t: T):
    uid = t.user()
    t.lab.login(uid)
    t.lab.restart("ledger", VAJRA_FAULT="crash_after_debit")
    st, r = t.pay(uid, key="K-crash-1")
    t.lab.until(lambda: not t.lab.running("ledger"), 5, "the ledger to crash")
    t.check("the ledger process died between the debit and the credit; Pay claims nothing", r["state"] == "PENDING", r["note"])
    t.lab.start("ledger")
    t.lab.wait("ledger")
    t.unmoved(uid)
    t.check("the journal and balances reconcile after the crash", not verify_ledger(LEDGER, t.lab.trust))
    st, r = t.pay(uid, key="K-crash-1")
    t.check("the retry commits exactly once", (r["state"], t.lab.balance(uid), t.lab.entries(r["tx_id"])) == ("COMMITTED", 950_000, 1), r["state"])
    t.recorded("settled", tx_id=r["tx_id"])


# ------------------------------------------------------------------ database and storage
@case("DB-01")
def injection(t: T):
    uid, n = t.user(), t.lab.entries()
    other = t.pay(t.user())[1]
    n, people = t.lab.entries(), len(t.lab.users())
    tok = t.lab.login(uid)
    s = "' OR '1'='1"
    got = [t.lab.api("pay-b", "GET", "/v1/payments/x'%20OR%20'1'='1", token=tok)[0], t.lab.api("vault", "GET", "/v1/cases/CASE-x'%20OR%201=1--", token=tok)[0], t.lab.api("pay-b", "POST", "/v1/login", {"user": s, "password": s})[0], t.lab.pay(uid, "INR", 50_000, "P-001'; DROP TABLE accounts;--")[0]]
    t.check("query-like input finds nothing and changes nothing", got == [404, 404, 401, 422], got)
    st, r = t.pay(uid, memo="'); DROP TABLE payments;--")
    t.check("in free text it is stored literally", r["state"] == "COMMITTED" and r["memo"] == "'); DROP TABLE payments;--")
    t.check("only the one real payment was added", t.lab.entries() == n + 1)
    st, c = t.lab.api("vault", "GET", "/v1/cases", token=tok)
    t.check("the customer's case list holds only their own cases", other["tx_id"] not in json.dumps(c), len(c["cases"]))
    t.recorded("access_denied")


@case("DB-02")
def read_denied(t: T):
    t.pay(t.user())
    look = "import sys\nfor p in sys.argv[1:] or {f!r}:\n try: open(p,'rb').read(1); print('READ', p); break\n except Exception as e: last=type(e).__name__\nelse: print(last)"
    files = [LEDGER, str(HOME / "state/vault/vault.db"), str(HOME / "state/controller/controller.db"), str(HOME / "keys/risk/sign.key"), str(HOME / "keys/vault/kem.key"), str(HOME / "demo-users.json")]
    got = as_user(61050, 61050, look.format(f=files))
    t.check("an application user cannot read the ledger, vault, controller, keys or passwords", got == "PermissionError", got)
    raw = (HOME / "state/vault/vault.db").read_bytes()
    t.check("even with the vault's file in hand, the evidence in it is encrypted", b"asked to send" not in raw and b'"intent"' not in raw and b"request_digest" not in raw)
    st, r = t.lab.api("vault", "GET", "/v1/tail", token=t.lab.login(t.user()))
    t.check("the vault's audit route refuses a customer", st == 403, r)
    t.recorded("access_denied", source="vault")


@case("DB-03")
def write_denied(t: T):
    uid = t.user()
    got = as_user(61051, UID["ledger"], SNEAK.format(p=LEDGER, q="SELECT count(*) FROM accounts"))
    t.check("the auditor role can read the ledger", got == "DONE", got)
    got = as_user(61051, UID["ledger"], SNEAK.format(p=LEDGER, q=f"UPDATE accounts SET balance=1 WHERE owner='{uid}'"))
    t.check("but cannot write to it", "readonly" in got, got)
    t.unmoved(uid)
    v = t.lab.client("vault", "admin", "observer").ok("GET", "/v1/verify")
    t.check("the evidence store still verifies from end to end", v["status"] == "VALID", f"{v['records']} records")


@case("DB-04")
def corrupted_copy(t: T):
    uid = t.user()
    r = t.pay(uid)[1]
    with tempfile.TemporaryDirectory() as d:
        copy = Path(d) / "copy.db"
        shutil.copy2(LEDGER, copy)
        t.check("an exact copy verifies", not verify_ledger(copy, t.lab.trust))
        for name, q in (("an amount", "UPDATE journal SET body=replace(body, '\"amount_minor\":50000', '\"amount_minor\":50001') WHERE tx_id=?"), ("a balance", "UPDATE accounts SET balance=balance+1 WHERE owner=?"), ("a missing entry", "DELETE FROM journal WHERE tx_id=?")):
            bad = Path(d) / "bad.db"
            shutil.copy2(copy, bad)
            with sqlite3.connect(bad) as db:
                n = db.execute(q, (uid if "owner" in q else r["tx_id"],)).rowcount
            found = verify_ledger(bad, t.lab.trust)
            t.check(f"changing {name} in a copy is detected", n and found, found[0] if found else "not detected")
    t.check("the original is untouched", not verify_ledger(LEDGER, t.lab.trust))


@case("DB-05")
def outage(t: T):
    uid = t.user()
    t.lab.login(uid)
    db = sqlite3.connect(LEDGER, isolation_level=None)
    db.execute("BEGIN EXCLUSIVE")
    try:
        st, r = t.pay(uid, key="K-outage")
        t.check("with the ledger database locked, the payment is not confirmed", r["state"] == "PENDING", r["note"])
    finally:
        db.execute("ROLLBACK")
        db.close()
    t.unmoved(uid)
    st, r = t.pay(uid, key="K-outage")
    t.check("after recovery the retry commits exactly once", (r["state"], t.lab.balance(uid), t.lab.entries(r["tx_id"])) == ("COMMITTED", 950_000, 1), r["state"])
    t.recorded("payment_state", tx_id=r["tx_id"], where=lambda d: d["to"] == "COMMITTED")
