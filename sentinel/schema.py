"""Writes the two contracts a UI is built from. Both are generated from the code that serves the API, so they cannot drift."""
from __future__ import annotations

import json
from pathlib import Path

SCREENS = [
    {"screen": "Dashboard", "purpose": "Is the layer healthy, and did the attacks fail?", "reads": ["getOverview", "listControls"], "live": ["evidence", "run"], "actions": ["startRun", "quarantineNode", "releaseNode"]},
    {"screen": "Attack lab", "purpose": "Pick an attack, watch every check arrive, see the verdict", "reads": ["listAttacks", "getRun"], "live": ["run", "check", "result"], "actions": ["startRun"]},
    {"screen": "Evidence stream", "purpose": "Every record as the vault receives it; flag anything that is not verified", "reads": ["listEvidence", "getEvidence"], "live": ["evidence"], "actions": []},
    {"screen": "Case", "purpose": "Timeline, findings, gaps, handoff graph and the cited assistant", "reads": ["listCases", "getCase", "getTrace"], "live": [], "actions": ["askCase", "downloadHandoff"]},
    {"screen": "Verify", "purpose": "Re-check the vault and ledger, or drop in a handoff file", "reads": ["verifyLive"], "live": [], "actions": ["verifyFile"]},
    {"screen": "Try a payment", "purpose": "Send synthetic money and see it committed, held or denied", "reads": ["listCustomers"], "live": ["evidence"], "actions": ["createCustomer", "makePayment"]},
]
RULES = ["Show only what the API returns. Never invent a status, a score or a green tick.", "HELD, DENIED, EXPIRED and REFUSED are correct outcomes, not errors.", "Always show `gaps` and `flags`; missing evidence is a finding.",
         "Render every string as text, never as HTML.", "NOT_RUN and BLOCKED are not passes. Give each its own colour.", "Amounts are whole minor units: divide INR by 100 and BTC by 100,000,000 for display.",
         "Label the product as a synthetic lab: no real money, bank or customer is involved."]


def write(out: Path, examples: dict | None) -> list[Path]:
    from .console import build
    out.mkdir(parents=True, exist_ok=True)

    class NoLab:
        pass
    import threading
    start, threading.Thread.start = threading.Thread.start, lambda self: None          # no background work is needed to describe the API
    try:
        api = build(NoLab(), "unused", []).openapi()
    finally:
        threading.Thread.start = start
    ex_file = out / "examples.json"
    if examples is None and ex_file.exists():
        examples = json.loads(ex_file.read_text(encoding="utf-8"))
    examples = examples or {}
    defs = {k: v for k, v in api["components"]["schemas"].items() if k not in ("HTTPValidationError", "ValidationError")}
    text = json.dumps(defs).replace("#/components/schemas/", "#/$defs/")
    ref = lambda s: json.loads(json.dumps(s).replace("#/components/schemas/", "#/$defs/"))
    ops = []
    for path, item in api["paths"].items():
        for method, op in item.items():
            code, ok = next((c, v) for c, v in op["responses"].items() if c.startswith("2"))
            body = next(iter(op.get("requestBody", {}).get("content", {}).values()), {}).get("schema")
            ops.append({"operationId": op["operationId"], "method": method.upper(), "path": path, "summary": op.get("description") or op["summary"], "parameters": ref(op.get("parameters", [])), **({"request": ref(body)} if body else {}),
                        "success": int(code), "response": ref(next(iter(ok.get("content", {"": {"schema": {}}}).values()))["schema"]), **({"example": examples[op["operationId"]]} if op["operationId"] in examples else {})})
            if op["operationId"] in examples and "application/json" in ok.get("content", {}):
                ok["content"]["application/json"]["example"] = examples[op["operationId"]]
    schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "https://vajra-sentinel.local/console-ui.schema.json", "title": "VAJRA Sentinel console UI contract",
              "description": "Everything a UI needs: data types in $defs, endpoints in x-endpoints with real example responses, suggested screens in x-screens, and display rules in x-rules.",
              "x-baseUrl": "http://127.0.0.1:8700", "x-auth": "Send 'Authorization: Bearer <token>' on every call; `vajra serve` prints the token. For live data, POST /api/v1/stream-ticket, then open new EventSource('/api/v1/stream?ticket=...'); each message's data is one StreamMessage.",
              "x-errors": "Any 4xx or 5xx reply is a Problem: {\"detail\": \"...\"}. 409 means the lab is busy with a run.", "x-screens": SCREENS, "x-rules": RULES, "x-endpoints": ops, "$defs": json.loads(text)}
    files = [(out / "vajra-ui.schema.json", schema), (out / "openapi.json", api)]
    if examples:
        files.append((ex_file, examples))
    for f, d in files:
        f.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return [f for f, _ in files]
