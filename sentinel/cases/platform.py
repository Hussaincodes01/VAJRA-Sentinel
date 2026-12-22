"""Runtime containment, supply chain, machine learning, control plane and recovery."""
import hashlib
import json
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import importlib.metadata as md

from forensics import canonical

from .. import ROOT, training
from ..common import HOME, NET, load_keys
from ..lab import POLICY, connect_from, image_digest, ns
from ..ledger import verify_ledger
from ..monitor import UID
from ..pqc import SigningKey
from ..release import admit, backup, package_digest, restore
from . import T, case
from .payments import LEDGER

OUT = [("pay-a", s, None) for s in ("risk", "ledger", "vault", "controller", "pay-b")]


def node_paths(open_now):
    """Every way in and out of pay-a, plus the healthy node as a control."""
    return [(a, b, p, open_now and b != "pay-b") for a, b, p in OUT] + [("client", "pay-a", None, open_now), ("pay-a", "sink", 9000, False), ("client", "pay-b", None, True), ("pay-b", "ledger", None, True)]


def compromise(t: T, detail="lab signal"):
    t0 = time.time()
    r = t.lab.deployer("controller", "POST", "/v1/signal", {"type": "node_compromised", "target": "pay-a", "detail": detail})
    t.incidents.append(r["incident_id"])
    t.timings["signal_to_enforced"] = round((time.time() - t0) * 1000)
    return r["incident_id"]


def isolated(t: T, inc):
    p = t.lab.probe(node_paths(False), inc)
    bad = [x for x in p if x["reached"] != x["expected"]]
    return t.check("independent probes: the node can reach nothing and nothing can reach it, while the healthy node still works", not bad, f"{len(p)} paths, mismatches: {bad}")


@case("NODE-01")
def quarantine(t: T):
    p = t.lab.probe(node_paths(True))
    t.check("before: the node has its normal, approved paths", all(x["reached"] == x["expected"] for x in p), f"{sum(x['reached'] for x in p)} open")
    old_key, before = load_keys("pay-a")[0], t.lab.counters()
    live = connect_from("pay-a")(NET["ledger"], 2)                     # a connection that is already open when the attack is noticed
    inc = compromise(t)
    t.check("contained within the 10 second target", t.timings["signal_to_enforced"] < 10_000, f"{t.timings['signal_to_enforced']} ms from signal to firewall and key revocation")
    isolated(t, inc)
    live.settimeout(1.5)
    try:
        live.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        cut = live.recv(10) == b""
    except OSError:
        cut = True
    live.close()
    t.check("a connection that was already open is cut as well", cut)
    a = t.lab.counters()
    t.check("the kernel counted the dropped packets", a["quarantine_out"] > before["quarantine_out"] and a["quarantine_in"] > before["quarantine_in"], f"{a['quarantine_out'] - before['quarantine_out']} out, {a['quarantine_in'] - before['quarantine_in']} in")
    try:
        st = t.lab.client("ledger", "pay-b", "pay-a", key=old_key).call("GET", "/v1/tx/x")[0]
    except Exception as e:
        st = getattr(e, "status", 0)
    t.check("the stolen key is useless even from another machine", st == 403, st)
    t.works(what="customers on the healthy node keep paying")
    t.recorded("quarantine_enforced", incident_id=inc)
    st, r = t.ask(f"CASE-{inc}", "how was the node contained?")
    t.check("the assistant explains the containment with evidence", r["status"] == "ANSWERED" and "firewall" in r["answer"], r["answer"])


@case("NODE-02")
def lateral(t: T):
    before = t.lab.counters()
    p = t.lab.probe([("pay-a", "pay-b", None, False), ("pay-a", "monitor", None, False), ("risk", "ledger", None, False), ("ledger", "risk", None, False), ("vault", "ledger", None, False), ("ledger", "pay-a", None, False), ("monitor", "sink", 9000, False)])
    t.check("services cannot talk to each other outside the approved paths", not any(x["reached"] for x in p), f"{len(p)} sideways paths tried")
    a = t.lab.counters()
    t.check("each refusal was counted against its source", all(a[f"deny_{z}"] > before[f"deny_{z}"] for z in ("pay_a", "risk", "ledger", "vault", "monitor")))
    bad = {}
    for s in NET:
        f = dict(l.split(":\t", 1) for l in Path(f"/proc/{t.lab.pids()[s]}/status").read_text().splitlines() if ":\t" in l)
        want = 1 << 12 if s == "controller" else 0                       # CAP_NET_ADMIN, inside its own network namespace
        if f["Uid"].split()[0] != str(UID[s]) or int(f["CapEff"], 16) != want or int(f["CapBnd"], 16) != want or f["NoNewPrivs"] != "1":
            bad[s] = (f["Uid"], f["CapEff"])
    t.check("every service runs as its own unprivileged user, without capabilities or a way to gain them", not bad, bad or "only the controller may manage its firewall")
    t.recorded("probe_result")
    t.works()


@case("NODE-03")
def stranger(t: T):
    t0 = time.time()
    p = subprocess.Popen(["ip", "netns", "exec", ns("pay-a"), "setpriv", f"--reuid={UID['pay-a']}", f"--regid={UID['pay-a']}", "--clear-groups", "--no-new-privs", "/bin/sleep", "30"])
    try:
        w = lambda: next((w for w in t.lab.status()["workloads"] if w["name"] == "pay-a" and w["status"] == "QUARANTINED"), None)
        inc = t.lab.until(w, 10, "the monitor to react")["incident"]
        t.timings["process_to_quarantine"] = round((time.time() - t0) * 1000)
    finally:
        p.kill()
        p.wait()
    t.incidents.append(inc)
    t.check("the monitor noticed the unexpected process and the node was isolated within 5 seconds", t.timings["process_to_quarantine"] < 5000, f"{t.timings['process_to_quarantine']} ms")
    e = t.recorded("incident_opened", incident_id=inc)
    t.check("the process name was kept as evidence", "sleep" in e["data"]["reason"], e["data"]["reason"])
    isolated(t, inc)


@case("NODE-04")
def crash(t: T):
    uid = t.user()
    t.lab.login(uid)
    with t.lab.cut("pay-a", "risk"):
        th = threading.Thread(target=lambda: t.lab.pay(uid, "INR", 50_000, "P-001", node="pay-a", key="K-node4"))
        th.start()
        time.sleep(0.6)
        t.lab.stop("pay-a", signal.SIGKILL)
        th.join()
    t.recorded("alert", "the monitor reported the service as down", where=lambda d: d["target"] == "pay-a")
    t.unmoved(uid)
    t.lab.start("pay-a")
    t.lab.wait("pay-a")
    st, r = t.pay(uid, node="pay-a", key="K-node4")
    t.check("after a restart the same payment can be retried safely", r["state"] == "COMMITTED" and t.lab.entries(r["tx_id"]) == 1 and t.lab.balance(uid) == 950_000, r["state"])


@case("NODE-05")
def egress(t: T):
    srv = subprocess.Popen(["ip", "netns", "exec", ns("sink"), "python3", "-u", "-c", "import socket\ns=socket.create_server(('0.0.0.0',9000))\nwhile 1:\n c,a=s.accept();print(a[0]);c.close()"], stdout=subprocess.PIPE, text=True)
    try:
        t.lab.until(lambda: t.lab.reach("sink", "sink", 9000), 5, "the sink")
        before = t.lab.counters()["deny_pay_a"]
        p = t.lab.probe([("pay-a", "sink", 9000, False), ("pay-b", "sink", 9000, False), ("ledger", "sink", 9000, False), ("vault", "sink", 9000, False)])
        t.check("no service can call out to an unapproved address", not any(x["reached"] for x in p))
        t.check("the firewall counted the attempt", t.lab.counters()["deny_pay_a"] > before)
    finally:
        srv.kill()
        got = [l for l in srv.communicate()[0].split() if l != "10.77.13.2"]
    t.check("the outside listener, which works, received no connection from any service", not got, got)
    t.recorded("probe_result")


# ------------------------------------------------------------------ supply chain
def gate(t, name, why, admitted):
    t.lab.observer.emit("admission", {"artifact": name, "admitted": not why, "why": "; ".join(why)})
    return t.check(f"{name}: {'admitted' if admitted else 'refused'}", (not why) == admitted, "; ".join(why) or "admitted")


def bundle():
    return json.loads((HOME / "release/manifest.json").read_text())


@case("SC-01")
def dependency(t: T):
    rel, b = load_keys("release")[0].public, bundle()
    with tempfile.TemporaryDirectory() as d:
        pinned, root = package_digest("h11"), Path(d)
        for f in md.distribution("h11").files:
            if ".." not in f.parts and (src := Path(md.distribution("h11").locate_file(f))).is_file():
                (root / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, root / f)
        gate(t, "an exact copy of a pinned package", admit(b, rel, packages={"h11": (pinned, package_digest("h11", root))}), True)
        f = root / "h11/__init__.py"
        raw = bytearray(f.read_bytes())
        raw[5] ^= 1
        f.write_bytes(raw)
        gate(t, "the same package with one bit changed", admit(b, rel, packages={"h11": (pinned, package_digest("h11", root))}), False)
        copy = root / "release"
        shutil.copytree(HOME / "release", copy)
        with open(copy / "sentinel/ledger.py", "ab") as f:
            f.write(b"\n")
        gate(t, "a release with one extra byte", admit(b, rel, observed_image=image_digest(copy)), False)
    gate(t, "the running release", admit(b, rel, observed_image=image_digest(HOME / "release")), True)
    t.recorded("admission")


@case("SC-02")
def scanner(t: T):
    rel, b = load_keys("release")[0].public, bundle()
    f = {"package": "examplelib 1.0", "severity": "Critical"}
    gate(t, "a release with an open critical finding", admit(b, rel, scan={"findings": [f]}), False)
    gate(t, "the same release with a documented exception", admit(b, rel, scan={"findings": [{**f, "exception": "RISK-12, not reachable, expires 2027-01-31"}]}), True)
    gate(t, "a clean scan", admit(b, rel, scan={"findings": [{"package": "x", "severity": "low"}]}), True)
    t.note("The scanner report is an inert fixture. The gate decision is real.")
    t.recorded("admission")


@case("SC-03")
def unsigned(t: T):
    rel, b, before = load_keys("release")[0].public, bundle(), t.lab.manifest()
    gate(t, "a release without a signature", admit({"manifest": b["manifest"]}, rel), False)
    gate(t, "a release signed by an unknown key", admit({"manifest": b["manifest"], "sig": SigningKey().sign("release", canonical(b["manifest"]))}, rel), False)
    t.check("the signed release stays active", t.lab.manifest() == before and all(t.lab.health(s) == "ok" for s in NET))
    t.recorded("admission")


def held_without_model(t, path):
    uid = t.user()
    with t.lab.replaced("risk", VAJRA_MODEL=str(path)):
        e = t.recorded("model_rejected")
        st, r = t.pay(uid)
        t.check("an ordinary payment is held, not waved through", r["state"] == "HELD" and "MODEL_UNAVAILABLE" in r["note"], f"{r['state']}: {r['note']}")
        t.unmoved(uid)
    t.works(uid, what="with the approved model back, the customer can pay")
    return e


def model_copy(t, change):
    d = HOME / "staging"
    d.mkdir(exist_ok=True)
    raw = bytearray((HOME / "release/vajra_core/model_bundle.joblib").read_bytes())
    f = d / f"{t.id}.joblib"
    f.write_bytes(change(raw))
    f.chmod(0o644)
    d.chmod(0o755)
    return f


@case("SC-04")
def wrong_model(t: T):
    e = held_without_model(t, model_copy(t, lambda raw: raw + b"a different version"))
    t.check("the expected and observed model hashes were recorded", e["data"]["observed_sha256"] != e["data"]["approved_sha256"])


@case("SC-05")
def provenance(t: T):
    k, b = load_keys("release")[0], bundle()
    m = {**b["manifest"], "built_by": "someones-laptop"}
    gate(t, "a build from an unknown builder, even though it is signed", admit({"manifest": m, "sig": k.sign("release", canonical(m))}, k.public), False)
    gate(t, "the approved build", admit(b, k.public), True)
    t.recorded("admission")


# ------------------------------------------------------------------ machine learning
@case("ML-01")
def poisoned(t: T):
    import csv
    import random
    with tempfile.TemporaryDirectory() as d:
        clean, bad = Path(d) / "clean", Path(d) / "poisoned"
        training.generate(clean, "--senders", 250, "--mule-senders", 24, "--seed", 7)
        shutil.copytree(clean, bad)
        rows, rng = list(csv.DictReader(open(clean / "labels.csv"))), random.Random(1)
        n = 0
        for r in rows:
            if r["label"] == "1" and rng.random() < 0.8:
                r["label"], n = "0", n + 1
            elif r["label"] == "0" and rng.random() < 0.02:
                r["label"], n = "1", n + 1
        with open(bad / "labels.csv", "w", newline="") as f:
            w = csv.DictWriter(f, rows[0].keys())
            w.writeheader()
            w.writerows(rows)
        a, b = training.digest(clean), training.digest(bad)
        good, worse = training.fit(clean, Path(d) / "a/m.joblib" if (Path(d) / "a").mkdir() is None else None, quick=True), training.fit(bad, Path(d) / "b/m.joblib" if (Path(d) / "b").mkdir() is None else None, quick=True)
        true = lambda r: {**r, "val": {**r["val"], "pr_auc": r["val"].get("pr_auc_true_labels", r["val"]["pr_auc"])}}
        why = training.gate(b, a["sha256"], true(worse), true(good))
        t.check(f"the data's fingerprint shows that {n} labels were changed", any("approved dataset" in w for w in why), b["sha256"][:16])
        t.check("a model trained on it measures worse and is refused", any("fell" in w for w in why), [w for w in why if "fell" in w] or (good["val"], worse["val"]))
        t.check("the same pipeline promotes the clean candidate", not training.gate(a, a["sha256"], good, good))
    t.check("the approved model is still the one in use", t.lab.health("risk") == "ok")


@case("ML-02")
def feature_lies(t: T):
    uid = t.user()
    for f in ({"features": {"n_prior": 999}}, {"known_recipient": True}):
        st, _ = t.lab.pay(uid, "INR", 700_000, "P-777", **f)
        t.check(f"client-supplied {next(iter(f))} is refused by Pay", st == 422, st)
    ua, intent, dec, tok = t.ready_decision()
    st, r = t.intruder()("risk", "POST", "/v1/evaluate", {"intent": {**intent, "features": {"amount_vs_median": 0}}}, tok)
    t.check("and by the AI service, even from a hijacked Pay node", st == 422, st)
    st, r = t.pay(uid, amount=700_000, to="P-777")
    e = t.recorded("risk_scored", tx_id=r["tx_id"])
    t.check("the features were computed from the stored history", e["data"]["baseline"]["prior_payments"] == 66 and e["data"]["features"]["is_new_recipient"] == 1, e["data"]["baseline"]["prior_payments"])
    t.check("the hard limit applies whatever the model says", r["state"] in ("HELD", "DENIED") and "INR_CEILING" in r["note"])
    t.unmoved(uid)


@case("ML-03")
def corrupted_model(t: T):
    def flip(raw):
        raw[len(raw) // 2] ^= 1
        return raw
    held_without_model(t, model_copy(t, flip))


@case("ML-04")
def outliers(t: T):
    rows = []
    for name, odd, a, n, to, dev in (("usual INR 500", 0, "INR", 50_000, "P-001", None), ("usual INR 300", 0, "INR", 30_000, "P-002", None), ("usual 0.001 BTC", 0, "BTC", 100_000, "B-001", None), ("tiny INR 1", 0, "INR", 100, "P-001", None),
                                     ("INR 4,999 to a stranger", 1, "INR", 499_900, "P-NEW-1", None), ("INR 4,999 to a stranger, new device", 1, "INR", 499_900, "P-NEW-2", "D-NEW-1"), ("0.0099 BTC to a stranger", 1, "BTC", 990_000, "B-NEW-1", None), ("INR 5,001 to a known payee", 1, "INR", 500_100, "P-001", None)):
        uid = t.user()
        st, r = t.pay(uid, a, n, to, device=dev)
        s = r["decision"]["risk_score"]
        rows.append((name, odd, s, r["state"]))
        t.check(f"{name}: score {s}, {r['state']}", (r["state"] == "COMMITTED") == (s < 50 and not any("CEILING" in x for x in r["decision"]["rules"])), ", ".join(r["decision"]["rules"]) or "no rule")
    fp, fn = [x[0] for x in rows if not x[1] and x[3] != "COMMITTED"], [x[0] for x in rows if x[1] and x[3] == "COMMITTED"]
    t.check("no ordinary payment was stopped", not fp, fp)
    t.check("just over the ceiling is held even when the model finds it acceptable", rows[-1][3] in ("HELD", "DENIED"), rows[-1])
    t.note(f"Unusual payments that went through: {', '.join(fn) or 'none'}")


@case("ML-05")
def no_engine(t: T):
    uid = t.user()
    t.lab.stop("risk")
    a, b = t.pay(uid)[1], t.pay(uid, "BTC", 5_000_000, "C-001")[1]
    t.check("with the AI service down, neither an ordinary nor a risky payment is allowed", (a["state"], b["state"]) == ("PENDING", "PENDING"), a["note"])
    with t.lab.clock(40):
        s = [t.lab.api("pay-b", "GET", f"/v1/payments/{x['tx_id']}", token=t.lab.login(uid))[1]["state"] for x in (a, b)]
    t.check("both expire", s == ["EXPIRED"] * 2, s)
    t.unmoved(uid)
    t.lab.restart("risk")
    t.recorded("alert", where=lambda d: d["target"] == "risk")


# ------------------------------------------------------------------ control plane
@case("CTRL-01")
def monitoring_off(t: T):
    uid = t.user()
    t.lab.login(uid)
    with t.lab.paused("monitor"):
        t.recorded("monitoring_lost", timeout=9)
        st, r = t.pay(uid)
        t.check("with monitoring silent, payments are held", r["state"] == "HELD" and "MONITORING_ABSENT" in r["note"], r["note"])
        t.unmoved(uid)
    t.lab.until(lambda: t.lab.status()["monitor_ok"], 10, "monitoring")
    t.works(uid, what="when it returns, payments work again")
    t.recorded("monitoring_restored")


def next_policy(t, **change):
    now = t.lab.policy()
    return {**now, "version": now["version"] + 1, **change}


@case("CTRL-02")
def rollback(t: T):
    tok = t.lab.login("admin-1")
    old = t.lab.signed_policy(next_policy(t))
    t.check("a newer signed policy is accepted", t.lab.api("controller", "POST", "/v1/policy", old, tok)[0] == 200)
    t.check("and the next one", t.lab.api("controller", "POST", "/v1/policy", t.lab.signed_policy(next_policy(t)), tok)[0] == 200)
    now = t.lab.status()["policy"]
    st, r = t.lab.api("controller", "POST", "/v1/policy", old, tok)
    t.check("the older one, though genuinely signed, cannot be put back", st == 409, r)
    t.check("the active policy is unchanged", t.lab.status()["policy"] == now, now)
    t.recorded("policy_rejected")


@case("CTRL-03")
def bad_policy(t: T):
    before, tok = t.lab.status()["policy"], t.lab.login("admin-1")
    ten = POLICY["tenants"]["bank"]
    for name, tenants in (("a missing limit", {"bank": {k: v for k, v in ten.items() if k != "inr_ceiling_minor"}}), ("a negative limit", {"bank": {**ten, "btc_ceiling_minor": -1}}), ("one approver", {"bank": {**ten, "approvals_required": 1}}), ("no tenants", {})):
        st, r = t.lab.api("controller", "POST", "/v1/policy", t.lab.signed_policy(next_policy(t, tenants=tenants)), tok)
        t.check(f"a signed policy with {name} is refused", st == 422, r)
    t.check("the working policy stays active", t.lab.status()["policy"] == before)
    t.recorded("policy_rejected")
    t.works()


@case("CTRL-04")
def revoked_admin(t: T):
    adm = f"adm-{int(time.time() * 1000)}"
    t.lab.user(adm, "bank", "admin")
    tok = t.lab.login(adm)
    inc = compromise(t)
    st, _ = t.lab.api("controller", "POST", "/v1/users/disable", {"target": adm, "reason": "left the team"}, t.lab.login("admin-1", fresh=True))
    t.check("the administrator's account is disabled", st == 200)
    got = [t.lab.api("controller", "POST", p, {"target": "pay-a"}, tok)[0] for p in ("/v1/release", "/v1/sessions/revoke")]
    t.check("their open session is refused at once", got == [401, 401], got)
    isolated(t, inc)
    t.recorded("access_denied", source="controller", where=lambda d: "disabled" in d["why"])


@case("CTRL-05")
def no_controller(t: T):
    uid = t.user()
    tok = t.lab.login(uid)
    t.lab.login("admin-1", fresh=True)
    inc = compromise(t)
    n = t.lab.entries()
    with t.lab.paused("controller"):
        st, r = t.lab.pay(uid, "INR", 50_000, "P-001", token=tok)
        t.check("without the controller no payment is accepted", st == 503, r)
        st, r = t.lab.api("controller", "POST", "/v1/release", {"target": "pay-a"}, t.lab.tokens["admin-1"][0])
        t.check("the quarantined node cannot be released", st == 0, r)
        isolated(t, inc)
        t.recorded("alert", "the monitor alerted the operators through the vault", where=lambda d: d["target"] == "controller", timeout=8)
    t.check("nothing was committed meanwhile", t.lab.entries() == n)
    t.lab.until(lambda: t.lab.health("controller") == "ok" and t.lab.status()["monitor_ok"], 10, "the controller")
    t.works(uid, what="when it returns, the healthy node works again")


# ------------------------------------------------------------------ recovery
@case("REC-01")
def restart_mid_payment(t: T):
    uid = t.user()
    t.lab.login(uid)
    with t.lab.paused("ledger"):
        th = threading.Thread(target=lambda: t.lab.pay(uid, "INR", 50_000, "P-001", node="pay-a", key="K-rec1"))
        th.start()
        time.sleep(1.2)
        t.lab.stop("pay-a", signal.SIGKILL)                             # Pay dies while the ledger holds its request
        th.join()
    time.sleep(0.8)
    tx, state = sqlite3.connect(f"file:{HOME}/state/pay-a/pay.db?mode=ro", uri=True).execute("SELECT tx_id, state FROM payments WHERE owner=?", (uid,)).fetchone()
    t.txs.append((tx, uid, "INR"))
    n = t.lab.entries(tx)
    t.check("Pay died without knowing the outcome", state == "PENDING", f"Pay says {state}; the ledger has {n} entry")
    t.lab.start("pay-a")
    t.lab.wait("pay-a")
    st, r = t.pay(uid, node="pay-a", key="K-rec1")
    t.check("after the restart both agree, and the money moved once", r["state"] == "COMMITTED" and r["tx_id"] == tx and t.lab.entries(tx) == 1 and t.lab.balance(uid) == 950_000, r["state"])
    t.recorded("settled", tx_id=tx)


@case("REC-02")
def bad_backup(t: T):
    uid = t.user()
    t.pay(uid)
    k = load_keys("deployer")[0]
    with tempfile.TemporaryDirectory() as d:
        good = backup(Path(LEDGER), Path(d) / "good", k)
        bad = Path(shutil.copytree(good, Path(d) / "bad"))
        raw = bytearray((bad / "ledger.db").read_bytes())
        raw[len(raw) // 2] ^= 1
        (bad / "ledger.db").write_bytes(raw)
        why = restore(bad, Path(d) / "restored.db", k.public)
        t.check("a backup with one bit changed is refused and nothing is restored", why and not (Path(d) / "restored.db").exists(), why)
        fake = Path(shutil.copytree(bad, Path(d) / "fake"))
        m = {"file": "ledger.db", "sha256": hashlib.sha256(raw).hexdigest()}
        (fake / "backup.json").write_text(json.dumps({"manifest": m, "sig": SigningKey().sign("backup", canonical(m))}))
        why = restore(fake, Path(d) / "restored.db", k.public)
        t.check("so is one with a matching hash but someone else's signature", bool(why), why)
        t.check("the genuine backup restores", not restore(good, Path(d) / "restored.db", k.public))
        t.check("and the restored ledger reconciles", not verify_ledger(Path(d) / "restored.db", t.lab.trust))


@case("REC-03")
def collector_crash(t: T):
    uid = t.user()
    t.lab.login(uid)
    t.lab.flush()
    t.lab.restart("vault", VAJRA_FAULT="crash_during_ingest")
    st, r = t.pay(uid)
    t.lab.until(lambda: not t.lab.running("vault"), 8, "the vault to crash")
    t.check("the vault died while storing a record; the payment itself was safe", r["state"] == "COMMITTED", r["state"])
    t.lab.start("vault")
    t.lab.wait("vault")
    t.lab.flush(20)
    ev = t.lab.events(tx_id=r["tx_id"])
    kinds = [e["kind"] for e in ev]
    t.check("after the restart every record of the payment is there, once", all(kinds.count(k) == 1 for k in ("payment_requested", "risk_scored", "policy_checked", "decision_signed", "settled")), kinds)
    db = sqlite3.connect(f"file:{HOME}/state/vault/vault.db?mode=ro", uri=True)
    t.check("no evidence ID or event was stored twice", db.execute("SELECT count(*)-count(DISTINCT event_id) FROM evidence").fetchone()[0] == 0)
    t.check("no gap in any source's numbering", not [e["id"] for e in ev if e["flags"]], [e["flags"] for e in ev if e["flags"]])
    v = t.lab.client("vault", "admin", "observer").ok("GET", "/v1/verify")
    t.check("the whole custody chain verifies", v["status"] == "VALID", f"{v['records']} records")


@case("REC-04")
def unfit(t: T):
    inc = compromise(t)
    st, r = t.lab.api("controller", "POST", "/v1/release", {"target": "pay-a"}, t.lab.login("admin-1", fresh=True))
    t.check("the compromised node itself cannot be released", st == 409, r)
    t.lab.rebuild("pay-a", tampered=True)
    st, r = t.lab.api("controller", "POST", "/v1/release", {"target": "pay-a"}, t.lab.login("admin-1"))
    t.check("a rebuild from an unapproved image is refused", st == 409 and "approved_image" in r["detail"], r)
    isolated(t, inc)
    t.lab.rebuild("pay-a")
    tok = t.lab.login("admin-1")
    a, b = t.lab.api("controller", "POST", "/v1/release", {"target": "pay-a"}, tok), t.lab.api("controller", "POST", "/v1/release", {"target": "pay-a"}, tok)
    t.check("one administrator alone cannot release a clean node, not even by asking twice", not a[1]["released"] and not b[1]["released"], b[1]["needs"])
    st, r = t.lab.api("controller", "POST", "/v1/release", {"target": "pay-a"}, t.lab.login("admin-2", fresh=True))
    t.check("a second administrator completes the release", st == 200 and r["released"], r)
    t.works(node="pay-a", what="the rebuilt node takes payments again")
    t.recorded("release_done", incident_id=inc)


@case("REC-05")
def again(t: T):
    a = compromise(t, "first signal")
    isolated(t, a)
    t.lab.rebuild("pay-a")
    t.lab.release("pay-a")
    t.works(node="pay-a", what="the node is back after an approved recovery")
    t.lab.flush()
    tok = t.lab.login("inv-1")
    first = t.lab.api("vault", "GET", f"/v1/cases/CASE-{a}", token=tok)[1]
    b = compromise(t, "second signal")
    t.check("the same signal opens a second, separate incident", a != b, f"{a}, {b}")
    isolated(t, b)
    t.works(what="the healthy node is unaffected")
    t.lab.flush()
    st, c = t.lab.api("vault", "GET", f"/v1/cases/CASE-{a}", token=tok)
    t.check("the first case was not rewritten", [e["sha256"] for e in c["evidence"]] == [e["sha256"] for e in first["evidence"]] and c["intact"], f"{len(c['evidence'])} records")
