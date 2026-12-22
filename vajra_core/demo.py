"""Live demo against a running server: python demo.py [http://127.0.0.1:8000]

The fixtures are dated 30 Nov 2026 and expire after five minutes, so each run re-dates them to now, recomputes the
digest and adds a short suffix to the transaction IDs.
"""
import json
import secrets
import sys
import time
import urllib.request
from pathlib import Path

from features import request_digest
from forensics import iso

URL, RUN = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/"), secrets.token_hex(2).upper()


def call(path, body=None):
    data = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
    with urllib.request.urlopen(urllib.request.Request(URL + path, data, {"content-type": "application/json"}), timeout=10) as r:
        return r.read()


for f in json.loads((Path(__file__).parent / "demo_fixtures.json").read_text())["fixtures"]:
    now = time.time()
    f = {**f, "tx_id": f"{f['tx_id']}-{RUN}", "created_at_utc": iso(now), "expires_at_utc": iso(now + 300)}
    f["request_digest"] = request_digest(f)
    r = json.loads(call("/evaluate", f))
    print(f"{r['tx_id']}: {r['decision']:<5} risk {r['risk_score']:>5}   {'; '.join(r['reasons']) or 'no rule triggered'}")

case = f"/case/T-003-{RUN}"
for q in ("why was it blocked?", "who else used this device?", "did the money move?", "what is the sender's real name?"):
    print(f"\nQ: {q}\nA: {json.loads(call(case + '/ask', {'question': q}))['answer']}")
pack = call(case)
i = pack.index(b'"manifest"') + 60
print("\nexported pack:           ", json.loads(call(case + "/verify", pack))["status"])
print("same pack, 1 byte changed:", json.loads(call(case + "/verify", pack[:i] + bytes([pack[i] ^ 1]) + pack[i + 1:]))["status"])
