"""Contract test for the console API: calls every endpoint of a live lab and checks each reply against the published schema.

Needs root and Linux, so it is skipped elsewhere:  sudo .venv/bin/python -m pytest tests/test_console_live.py
Set VAJRA_UPDATE_EXAMPLES=1 to refresh the example replies in docs/ui.
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

jsonschema = pytest.importorskip("jsonschema")
ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(sys.platform != "linux" or os.geteuid() != 0 or not os.environ.get("VAJRA_LIVE"), reason="needs root; set VAJRA_LIVE=1")
SCHEMA = json.loads((ROOT / "docs/ui/vajra-ui.schema.json").read_text(encoding="utf-8"))
OPS, TOKEN, URL, SEEN = {o["operationId"]: o for o in SCHEMA["x-endpoints"]}, "test-token-for-the-console-api", "http://127.0.0.1:8791", {}


def http(method, path, body=None, token=TOKEN, raw=None, headers=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    q = urllib.request.Request(URL + path, data, {"content-type": "application/json", **({"authorization": f"Bearer {token}"} if token else {}), **(headers or {})}, method=method)
    try:
        with urllib.request.urlopen(q, timeout=60) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def valid(instance, schema):
    jsonschema.validate(instance, {"$defs": SCHEMA["$defs"], **schema}, cls=jsonschema.Draft202012Validator)


def call(op, body=None, query="", **params):
    o = OPS[op]
    st, raw, _ = http(o["method"], o["path"].format(**params) + query, body)
    d = json.loads(raw)
    assert st == o["success"], (op, st, d)
    valid(d, o["response"])
    SEEN[op] = d
    return d


@pytest.fixture(scope="module", autouse=True)
def console():
    env = {**os.environ, "VAJRA_PYTHON": sys.executable, "VAJRA_CONSOLE_TOKEN": TOKEN}
    subprocess.run([ROOT / "vajra", "up"], env=env, check=True)
    p = subprocess.Popen([ROOT / "vajra", "serve", "--port", "8791", "--ui", "http://localhost:3000"], env=env)
    for _ in range(100):
        try:
            http("GET", "/api/v1/attacks")
            break
        except OSError:
            time.sleep(0.1)
    yield
    p.terminate()
    p.wait(10)
    if os.environ.get("VAJRA_UPDATE_EXAMPLES"):
        keep = {k: (v[:2] if isinstance(v, list) else v) for k, v in SEEN.items()}
        keep["createStreamTicket"] = {"ticket": "one-time-value"}
        (ROOT / "docs/ui/examples.json").write_text(json.dumps(keep, ensure_ascii=False), encoding="utf-8")
    subprocess.run([ROOT / "vajra", "down"], env=env)


def finished(rid):
    for _ in range(600):
        r = call("getRun", run_id=rid)
        if r["state"] != "running":
            return r
        time.sleep(0.2)
    raise AssertionError("the run did not finish")


def test_every_endpoint_matches_the_published_schema():
    got, ticket = [], call("createStreamTicket")["ticket"]

    def listen():
        try:
            with urllib.request.urlopen(f"{URL}/api/v1/stream?ticket={ticket}", timeout=40) as r:
                for line in r:
                    if line.startswith(b"data: "):
                        got.append(json.loads(line[6:]))
        except OSError:
            pass
    threading.Thread(target=listen, daemon=True).start()
    time.sleep(1)
    assert len(call("listAttacks")) == 91
    call("listControls")
    c = call("createCustomer", {"id": "U-100", "tenant": "bank"})
    assert c["inr_minor"] == 1_000_000
    ok = call("makePayment", {"customer_id": "U-100", "asset": "INR", "amount_minor": 50000, "recipient_id": "P-001"})
    assert ok["state"] == "COMMITTED" and ok["balance_minor"] == 950_000
    bad = call("makePayment", {"customer_id": "U-100", "asset": "BTC", "amount_minor": 5_000_000, "recipient_id": "C-001", "new_device": True})
    assert bad["state"] == "DENIED"
    call("listCustomers")
    time.sleep(1.5)
    case = call("getCase", case_id=bad["case_id"])
    assert case["intact"] and case["findings"]
    a = call("askCase", {"question": "why was it stopped?"}, case_id=bad["case_id"])
    assert a["status"] == "ANSWERED" and "BTC_CEILING" in a["answer"]
    t = call("getTrace", ref=bad["tx_id"])
    assert {n["id"] for n in t["nodes"]} >= {"customer", "pay-b", "risk"}
    e = call("listEvidence", query="?limit=5")
    assert call("getEvidence", evidence_id=e["items"][-1]["evidence_id"])["data"]
    q = call("quarantineNode", node="pay-a")
    assert not any(p["reached"] for p in q["probes"])
    o = call("getOverview")
    assert not o["ready"] and o["incidents"][0]["status"] == "contained"
    assert call("releaseNode", node="pay-a")["released"]
    r = call("startRun", {"attacks": ["BR-04"]})
    assert http("POST", "/api/v1/runs", {"attacks": ["BR-04"]})[0] == 409                     # one at a time
    done = finished(r["run_id"])
    assert done["counts"]["PASS"] == 1 and not done["release_gate_open"] and done["results"][0]["checks"]
    call("listRuns")
    call("getOverview")
    assert [v["status"] for v in call("verifyLive")] == ["VALID", "VALID"]
    st, raw, h = http("GET", f"/api/v1/cases/{bad['case_id']}/handoff")
    assert st == 200 and "attachment" in h["content-disposition"]
    st, v, _ = http("POST", "/api/v1/verify", raw=raw)
    assert json.loads(v)["status"] == "VALID"
    i = len(raw) // 2
    st, v, _ = http("POST", "/api/v1/verify", raw=raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:])
    SEEN["verifyFile"] = json.loads(v)
    valid(SEEN["verifyFile"], OPS["verifyFile"]["response"])
    assert SEEN["verifyFile"]["status"] == "TAMPERED"
    assert len(call("listCases")) > 1
    time.sleep(1)
    kinds = {m["type"] for m in got}
    assert kinds >= {"evidence", "run", "check", "result"}, kinds
    for m in got:
        valid(m, {"$ref": "#/$defs/StreamMessage"})
    SEEN["stream"] = next(m for m in got if m["type"] == "check")
    assert set(OPS) - set(SEEN) <= {"downloadHandoff"}, set(OPS) - set(SEEN)


def test_access_rules():
    for o in OPS.values():
        path = o["path"].format(run_id="x", case_id="x", ref="x", evidence_id="EV-000001", node="pay-a")
        for token in (None, "wrong"):
            st = http(o["method"], path + ("?ticket=x" if o["operationId"] == "stream" else ""), {} if o["method"] == "POST" else None, token)[0]
            assert st == 401, (o["operationId"], st)
    ticket = json.loads(http("POST", "/api/v1/stream-ticket")[1])["ticket"]
    with urllib.request.urlopen(f"{URL}/api/v1/stream?ticket={ticket}", timeout=5) as r:
        assert r.status == 200
    assert http("GET", f"/api/v1/stream?ticket={ticket}")[0] == 401                           # used once
    assert http("GET", "/api/v1/attacks", headers={"origin": "http://localhost:3000"})[2]["access-control-allow-origin"] == "http://localhost:3000"
    assert "access-control-allow-origin" not in http("GET", "/api/v1/attacks", headers={"origin": "https://evil.test"})[2]


def test_errors_are_plain_and_leak_nothing():
    for method, path, body, want in (("GET", "/api/v1/cases/CASE-NOPE", None, 404), ("GET", "/api/v1/runs/nope", None, 404), ("GET", "/api/v1/evidence/EV-999999", None, 404), ("GET", "/api/v1/trace/TX-NOPE", None, 404),
                                     ("POST", "/api/v1/runs", {"attacks": ["NOPE"]}, 422), ("POST", "/api/v1/runs", {}, 422), ("POST", "/api/v1/customers", {"id": "../x"}, 422), ("POST", "/api/v1/customers", {"id": "\ud800"}, 422),
                                     ("POST", "/api/v1/payments", {"customer_id": "admin-1", "asset": "INR", "amount_minor": 1, "recipient_id": "P-1"}, 404), ("POST", "/api/v1/nodes/ledger/quarantine", None, 422), ("POST", "/api/v1/nodes/pay-a/release", None, 409)):
        st, raw, _ = http(method, path, body)
        assert st == want, (path, st, raw)
        valid(json.loads(raw), {"$ref": "#/$defs/Problem"})
        assert b"Traceback" not in raw and b"/var/lib" not in raw
