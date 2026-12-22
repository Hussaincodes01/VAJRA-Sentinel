"""Negative controls: remove one defence at a time and check that its attack now succeeds, so the matching case must fail.

A suite that stays green when a defence is missing proves nothing. Each change is made in a throwaway copy, never here.
    sudo .venv/bin/python tools/prove_tests.py [name ...]
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
L, C, P, V, K, R, Q, B, H, M = (f"sentinel/{n}.py" for n in ("ledger", "controller", "pay", "vault", "channel", "risk", "pqc", "lab", "common", "common"))

REMOVED = {
    "ledger does not check the decision's signature": ([(L, 'bool(d) and verify(self.trust("risk"), "decision", canonical(d), dec.get("sig"))', "True")], ["BR-03", "BR-04", "PAY-04", "REH-A", "REH-C"]),
    "only the post-quantum half of a signature is checked": ([(Q, 'Ed25519PublicKey.from_public_bytes(unb64(public["ed25519"])).verify(unb64(sig["ed25519"]), m)', "pass")], ["BR-04"]),
    "only the classical half of a signature is checked": ([(Q, 'MLDSA65PublicKey.from_public_bytes(unb64(public["mldsa65"])).verify(unb64(sig["mldsa65"]), m)', "pass")], ["BR-04"]),
    "ledger ignores decision expiry": ([(L, "left > 0)", "True)")], ["BR-02"]),
    "ledger does not bind the decision to the request": ([(L, '("INTENT_UNCHANGED", d.get("intent_digest") == intent_digest(intent) and d.get("tx_id") == intent.get("tx_id"))', '("INTENT_UNCHANGED", True)'),
                                                          (L, 'all(d.get(k) == intent.get(k) and intent.get(k) for k in ("sender_id", "recipient_id", "asset", "amount_minor", "tenant"))', "True")], ["PAY-03", "PAY-05"]),
    "ledger does not check funds": ([(L, " AND balance>=?\"", " AND ?>=0\""), (L, " CHECK(balance >= 0)", "")], ["LED-02", "LED-03"]),
    "debit and credit are separate transactions": ([(H, 'self.raw.execute("BEGIN IMMEDIATE")', "pass"), (H, 'self.raw.execute("COMMIT")', "pass")], ["LED-05"]),
    "quarantine revokes the key but leaves the network open": ([(C, "            self.block(name)                                               # network", "            pass  # network")], ["NODE-01"]),
    "quarantine blocks the network but leaves the key valid": ([(C, 'peer_ok = b.peer is None or (bool(t) and t["status"] == "ACTIVE" and t["kid"] == b.kid)', "peer_ok = True")], ["NODE-01"]),
    "firewall allows what it does not know": ([(B, 'counter name deny_{c(z)} drop', 'counter name deny_{c(z)} accept')], ["NET-01", "NODE-02", "NODE-05"]),
    "payments continue without monitoring": ([(R, 'not g["monitor_ok"], "the monitoring', 'False, "the monitoring'), (L, '("MONITORING_ALIVE", g["monitor_ok"])', '("MONITORING_ALIVE", True)')], ["CTRL-01"]),
    "Pay accepts unknown fields": ([(P, 'refused."""\n    model_config = ConfigDict(extra="forbid")', 'refused."""\n    model_config = ConfigDict(extra="ignore")')], ["API-05", "WEB-04", "AZ-04"]),
    "anyone may open any case": ([(V, "        if not ok:                                                  # the same", "        if False:  # the same")], ["EV-05", "RAG-03"]),
    "vault believes the source an event claims": ([(V, 'if ev.get("source") != peer or not verify(self.trust(peer), "event", canonical(ev), sig) or old:', "if old:")], ["EV-03"]),
    "vault does not check clocks": ([(V, "if off > SKEW or off < -3600:", "if False:")], ["EV-04"]),
    "any model file is loaded": ([(R, 'if seen != reg["entry"]["model_sha256"]:', "if False:")], ["SC-04"]),
    "policies may go backwards": ([(C, "if p.version <= have:", "if False:"), (C, "INSERT INTO policies VALUES", "INSERT OR REPLACE INTO policies VALUES")], ["CTRL-02"]),
    "channel accepts replays": ([(K, 'if type(seq) is not int or seq in s["seen"]:', "if False:")], ["BR-01"]),
    "one administrator can release a node": ([(C, 'if not inc["release_by"] or inc["release_by"] == admin:', "if False:")], ["REC-04"]),
    "sessions never expire": ([(C, 'if now() >= s["expires"]:', "if False:")], ["AUTH-03"]),
    "password guesses are unlimited": ([(C, "FAILS, FAIL_WINDOW, HEARTBEAT_MAX = 900, 5,", "FAILS, FAIL_WINDOW, HEARTBEAT_MAX = 900, 10 ** 9,")], ["AUTH-01"]),
    "requests are unlimited": ([(P, "INTENT_TTL, RATE, BURST = 30, 20.0, 40", "INTENT_TTL, RATE, BURST = 30, 1e9, 10 ** 9")], ["NET-03"]),
    "a user may act for another account": ([(R, 'if not u or u["id"] != intent["sender_id"] or', "if not u or")], ["AUTH-05"]),
}


def main():
    want = [k for k in REMOVED if not sys.argv[1:] or any(a.lower() in k for a in sys.argv[1:])]
    env, bad = {**os.environ, "VAJRA_PYTHON": sys.executable}, 0
    for n, name in enumerate(want, 1):
        edits, cases = REMOVED[name]
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "copy"
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", "training-work"))
            for f, a, b in edits:
                s = (copy / f).read_text()
                if s.count(a) != 1:
                    raise SystemExit(f"{name}: the code changed, so this removal no longer applies ({f}: {a[:60]})")
                (copy / f).write_text(s.replace(a, b))
            subprocess.run([copy / "vajra", "up"], env=env, check=True, capture_output=True)
            subprocess.run([copy / "vajra", "attack", "run", *cases, "--brief"], env=env, capture_output=True)
            home = Path(os.environ.get("VAJRA_HOME", "/var/lib/vajra"))
            res = json.loads(max((home / "runs").glob("run-*/report.json")).read_text())["results"]
        missed = [r["test_id"] for r in res if r["status"] != "FAIL"]
        bad += bool(missed)
        print(f"{n:>2}/{len(want)}  {'MISSED ' if missed else 'caught '}  {name}")
        for r in res:
            first = next((c for c in r["checks"] if not c["ok"]), None)
            print(f"         {r['test_id']:<8} {'fails: ' + first['check'] if first else r['status']}")
    subprocess.run([ROOT / "vajra", "down"], env=env, capture_output=True)
    print(f"\n{len(want) - bad} of {len(want)} removed defences were caught")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
