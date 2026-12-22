"""The console API: everything the command line shows, as JSON over HTTP, for a web UI.

It is for the operator's own machine: it listens on 127.0.0.1, every call needs the token printed at start, and only the UI
addresses you allow may call it from a browser. Nothing here can make a payment pass or a check turn green; it reads real state.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import queue
import re
import secrets
import threading
import time
from typing import Annotated, Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Path as P, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from forensics import canonical, iso, money
from pydantic import BaseModel, ConfigDict, Field

from .channel import ChannelError
from .common import HOME, NET, PAY_NODES
from .lab import Lab, LabError, image_digest
from .ledger import verify_ledger
from .pqc import KEM_ALG, SIG_ALG

log = logging.getLogger("vajra.console")
Status = Literal["PASS", "FAIL", "BLOCKED", "NOT_RUN"]
Asset = Literal["INR", "BTC"]
Utc = Annotated[str, Field(description="UTC time, ISO 8601", examples=["2026-12-23T00:31:07.412Z"])]
Ref = Annotated[str, P(pattern=r"^[A-Za-z0-9._-]{1,80}$")]


class M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Service(M):
    name: str = Field(description="Service and network zone", examples=["ledger"])
    role: str = Field(description="What it does, in a few words")
    state: Literal["ACTIVE", "QUARANTINED"]
    health: Literal["ok", "degraded", "down"]
    key_id: str = Field(description="Fingerprint of its current hybrid key")
    incident_id: str | None = Field(description="Open or most recent incident for this service")
    can_quarantine: bool = Field(description="True for the two Pay nodes")


class Incident(M):
    incident_id: str
    target: str
    status: Literal["contained", "closed"]
    opened_utc: Utc
    closed_utc: Utc | None


class RunCounts(M):
    PASS: int
    FAIL: int
    BLOCKED: int
    NOT_RUN: int


class Overview(M):
    """Dashboard header."""
    ready: bool = Field(description="Every service is active and healthy, and monitoring is alive")
    policy_name: str
    policy_version: int
    policy_digest: str
    signature_algorithm: str = Field(examples=[SIG_ALG])
    key_exchange_algorithm: str = Field(examples=[KEM_ALG])
    encryption_algorithm: str = Field(examples=["AES-256-GCM"])
    release_verified: bool = Field(description="The running code matches its signed manifest")
    evidence_records: int
    ledger_entries: int
    packets_refused: int = Field(description="Dropped because no rule allowed them")
    packets_quarantined: int = Field(description="Dropped because a node is isolated")
    tenants: list[str]
    services: list[Service]
    incidents: list[Incident]
    last_run: RunSummary | None


class Attack(M):
    """One scenario in the catalog."""
    id: str = Field(examples=["BR-04"])
    priority: Literal["P0", "P1"]
    title: str
    area: str = Field(description="Use this to group the list")
    stimulus: str = Field(description="What the attacker does")
    expected: str = Field(description="What the defence must do")
    evidence: str
    last_status: Status
    last_run_id: str | None


class Check(M):
    text: str = Field(description="What was verified")
    ok: bool
    seen: str = Field(description="The value actually observed")


class Analysis(M):
    case_id: str
    question: str
    answer: str | None
    gaps: list[str]


class AttackResult(M):
    attack_id: str
    title: str
    priority: Literal["P0", "P1"]
    status: Status
    reason: str | None = Field(description="Set when the case could not finish")
    started_utc: Utc
    seconds: float
    checks: list[Check]
    notes: list[str]
    timings_ms: dict[str, float]
    tx_ids: list[str]
    incident_ids: list[str]
    evidence_ids: list[str]
    analysis: Analysis | None


class RunSummary(M):
    run_id: str
    state: Literal["running", "finished", "failed"]
    total: int = Field(description="Attacks in this run")
    done: int
    current: str | None = Field(description="Attack running now")
    counts: RunCounts = Field(description="NOT_RUN counts the rest of the catalog")
    release_gate_open: bool = Field(description="True only when the whole catalog ran and passed")


class Run(RunSummary):
    results: list[AttackResult]


class StartRun(M):
    attacks: list[str] = Field(min_length=1, max_length=91, description="IDs (BR-04), families (BR), P0, P1, baseline or all", examples=[["REH-A"]])


class Evidence(M):
    evidence_id: str = Field(examples=["EV-000123"])
    kind: str = Field(examples=["quarantine_enforced"])
    source: str = Field(description="The service that was cryptographically identified as the sender")
    status: Literal["verified", "untrusted", "revoked_source", "FAILED_VERIFICATION"]
    flags: list[str] = Field(description="Gaps, clock conflicts, false claims")
    text: str = Field(description="One plain sentence, safe to show as text")
    event_utc: str = Field(description="When the source says it happened")
    ingest_utc: Utc = Field(description="When the vault received it")
    tx_id: str | None
    incident_id: str | None
    sha256: str


class EvidenceDetail(Evidence):
    data: dict | None = Field(description="The full record. Treat every string in it as untrusted text")


class EvidencePage(M):
    items: list[Evidence]
    cursor: int = Field(description="Pass as `after` to get only newer records")


class CaseRow(M):
    case_id: str = Field(examples=["CASE-INC-1A2B3C4D0"])
    type: Literal["payment", "incident"]
    tenant: str | None
    opened_utc: Utc


class TimelineItem(M):
    event_utc: str
    source: str
    text: str
    evidence_id: str
    flags: list[str]


class Finding(M):
    text: str
    evidence_id: str


class Case(M):
    case_id: str
    type: Literal["payment", "incident"]
    intact: bool = Field(description="Every record passed its hash, decryption and custody check")
    timeline: list[TimelineItem]
    findings: list[Finding]
    gaps: list[str] = Field(description="What is missing or in doubt. Always show this")
    evidence: list[Evidence]


class Question(M):
    question: str = Field(min_length=1, max_length=500, examples=["why was it stopped?"])


class Answer(M):
    status: Literal["ANSWERED", "INSUFFICIENT_EVIDENCE"]
    answer: str = Field(description="Sentences, each followed by its [evidence ID]")
    citations: list[str]
    reason: str | None = Field(description="Why there is no answer")
    gaps: list[str]


class Handoff(M):
    """One arrow between two parties, with the record that proves it."""
    at_utc: str
    sender: str
    receiver: str
    item: str = Field(description="What was handed over", examples=["signed decision"])
    result: str
    evidence_id: str
    sha256: str


class Node(M):
    id: str
    kind: Literal["party", "service"]


class Edge(M):
    source: str
    target: str
    label: str
    evidence_id: str


class Trace(M):
    ref: str
    handoffs: list[Handoff]
    nodes: list[Node] = Field(description="Ready for a graph view")
    edges: list[Edge]


class Verification(M):
    status: Literal["VALID", "TAMPERED"]
    checked: str
    problems: list[str]


class Control(M):
    id: str
    group: str
    control: str
    status: Literal["implemented", "partial", "planned"]
    code: str
    cases: list[str] = Field(description="Attacks that prove it")
    note: str | None = None


class NewCustomer(M):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{1,30}$", examples=["U-100"])
    tenant: str = "bank"


class Customer(M):
    id: str
    tenant: str
    inr_minor: int = Field(description="Balance in paise, read from the ledger file")
    btc_minor: int = Field(description="Balance in satoshis, read from the ledger file")


class NewPayment(M):
    customer_id: str
    asset: Asset
    amount_minor: int = Field(gt=0, le=10 ** 15, description="Paise for INR, satoshis for BTC", examples=[50000])
    recipient_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$", examples=["P-001"])
    node: Literal["pay-a", "pay-b"] = "pay-b"
    new_device: bool = Field(default=False, description="Pay from a device this customer never used")


class Payment(M):
    tx_id: str
    case_id: str
    state: Literal["PENDING", "HELD", "DENIED", "REFUSED", "EXPIRED", "COMMITTED"]
    note: str = Field(description="Rules or reason behind the state")
    amount_text: str = Field(examples=["INR 500.00"])
    recipient_id: str
    risk_score: float | None = Field(description="0 to 100; 50 or more means HOLD. A ranking, not a probability of fraud")
    decision: Literal["ALLOW", "HOLD", "DENY"] | None
    balance_minor: int = Field(description="Balance after the attempt, read from the ledger file")


class Containment(M):
    incident_id: str
    enforced_in_ms: float | None
    probes: list[Probe]


class Probe(M):
    source: str
    target: str
    reached: bool
    expected: bool


class Release(M):
    node: str
    released: bool
    checks: dict[str, bool]


class Ticket(M):
    ticket: str = Field(description="Use once, within 30 seconds: /api/v1/stream?ticket=...")


class Problem(M):
    detail: str


class StreamMessage(M):
    """What arrives on /api/v1/stream. `type` says which one of the other fields is set."""
    type: Literal["evidence", "run", "check", "result", "ping"]
    evidence: Evidence | None = None
    run: RunSummary | None = None
    check: Check | None = Field(default=None, description="A single check, as it completes")
    attack_id: str | None = Field(default=None, description="Set with check and result")
    result: AttackResult | None = None


for m in (Overview, Run, Containment, StreamMessage):
    m.model_rebuild()

ROLES = {"controller": "Identity, policy and quarantine", "pay-a": "Payment API", "pay-b": "Payment API", "risk": "AI risk score and signed decision", "ledger": "Only place money can move", "vault": "Evidence and assistant", "monitor": "Watches every service"}


class Console:
    def __init__(self, lab: Lab):
        self.lab, self.lock, self.runs, self.busy = lab, threading.Lock(), {}, None
        self.subs, self.tickets = set(), {}
        for f in sorted((HOME / "runs").glob("run-*/report.json")):
            r = json.loads(f.read_text(encoding="utf-8"))
            self.runs[r["run_id"]] = {"state": "finished", "ids": [x["test_id"] for x in r["results"]], "results": r["results"], "current": None}

    # -------------------------------------------------------------- live stream
    def publish(self, **msg):
        text = StreamMessage(**msg).model_dump_json(exclude_unset=True)
        for q in list(self.subs):
            try:
                q.put_nowait(text)
            except queue.Full:                      # a browser that stopped reading must not slow the lab down
                self.subs.discard(q)

    def tail(self):
        n = None
        while True:
            time.sleep(0.4)
            if not self.subs:
                n = None
                continue
            try:
                n = self.lab.last_event() if n is None else n
                for e in self.lab.events(after=n):
                    n = e["n"]
                    self.publish(type="evidence", evidence=evidence(e))
            except (ChannelError, LabError, OSError):
                time.sleep(1)

    # -------------------------------------------------------------- runs
    def summary(self, rid) -> dict:
        from .cases import CATALOG
        r = self.runs[rid]
        c = {s: sum(x["status"] == s for x in r["results"]) for s in ("PASS", "FAIL", "BLOCKED")}
        return {"run_id": rid, "state": r["state"], "total": len(r["ids"]), "done": len(r["results"]), "current": r["current"], "counts": {**c, "NOT_RUN": len(CATALOG) - len(r["results"])},
                "release_gate_open": c["PASS"] == len(CATALOG)}

    def start(self, words) -> str:
        from .cli import pick
        ids = pick(words)
        if not self.lock.acquire(blocking=False):
            raise HTTPException(409, f"the lab is busy with {self.busy}")
        rid = time.strftime("run-%Y%m%d-%H%M%S")
        while rid in self.runs:
            rid += "b"
        self.busy, self.runs[rid] = rid, {"state": "running", "ids": ids, "results": [], "current": ids[0]}
        threading.Thread(target=self._run, args=(rid, ids), daemon=True).start()
        return rid

    def _run(self, rid, ids):
        from . import cases
        from .cli import write_report
        r = self.runs[rid]
        try:
            for i in ids:
                r["current"] = i
                self.publish(type="run", run=self.summary(rid))

                def say(kind, *x, i=i):
                    if kind == "check":
                        self.publish(type="check", attack_id=i, check={"text": x[0], "ok": x[1], "seen": x[2]})
                res = cases.run(self.lab, i, rid, say)
                r["results"].append(res)
                self.publish(type="result", attack_id=i, result=result(res))
            write_report(rid, r["results"])
            r["state"] = "finished"
        except Exception:
            log.exception("run %s stopped", rid)
            r["state"] = "failed"
        finally:
            r["current"], self.busy = None, None
            self.lock.release()
            self.publish(type="run", run=self.summary(rid))


def evidence(e, detail=False) -> dict:
    out = {"evidence_id": e["id"], **{k: e[k] for k in ("kind", "source", "status", "flags", "text", "event_utc", "ingest_utc", "sha256")}, "tx_id": e.get("tx_id"), "incident_id": e.get("incident_id")}
    return {**out, "data": e.get("data")} if detail else out


def result(r) -> dict:
    return {"attack_id": r["test_id"], **{k: r[k] for k in ("title", "priority", "status", "reason", "started_utc", "seconds", "notes", "timings_ms", "tx_ids", "incident_ids", "evidence_ids", "analysis")},
            "checks": [{"text": c["check"], "ok": c["ok"], "seen": c["seen"]} for c in r["checks"]]}


def kind_of(cid):
    return "incident" if cid.startswith("CASE-INC-") else "payment"


def build(lab: Lab, token: str, origins: list[str]) -> FastAPI:
    c = Console(lab)
    threading.Thread(target=c.tail, daemon=True).start()

    def auth(request: Request):
        h = request.headers.get("authorization", "")
        if not hmac.compare_digest(h.encode("utf-8", "replace"), f"Bearer {token}".encode()):
            raise HTTPException(401, "send the console token: Authorization: Bearer <token>")

    errors = {401: {"model": Problem, "description": "The token is missing or wrong"}, 404: {"model": Problem, "description": "Nothing with this ID"}, 409: {"model": Problem, "description": "The lab is busy or refuses this now"},
              422: {"model": Problem, "description": "The request is not valid"}, 503: {"model": Problem, "description": "The lab or one of its services is not available"}}
    app = FastAPI(title="VAJRA Sentinel console API", version="1.0.0", docs_url=None, redoc_url=None,
                  description="Runs live attacks on a synthetic payment lab and shows the evidence. Amounts are whole minor units: paise for INR, satoshis for BTC.")
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"], allow_headers=["authorization", "content-type"])
    r = {"dependencies": [Depends(auth)], "responses": errors}

    @app.exception_handler(LabError)
    @app.exception_handler(ChannelError)
    @app.exception_handler(OSError)
    async def lab_away(_, e):
        return JSONResponse({"detail": str(e)[:300]}, 503)

    from fastapi.exceptions import RequestValidationError

    @app.exception_handler(RequestValidationError)
    async def invalid(_, e):
        return JSONResponse({"detail": "; ".join(f"{'.'.join(map(str, x['loc'][1:]))}: {x['msg']}" for x in e.errors())[:500].encode("ascii", "backslashreplace").decode()}, 422)

    def free():
        """Manual actions wait until no run is using the lab."""
        if not c.lock.acquire(blocking=False):
            raise HTTPException(409, f"the lab is busy with {c.busy}")
        try:
            yield
        finally:
            c.lock.release()

    def reader(cid):
        from .cli import investigators
        for who in investigators(lab):
            st, d = lab.api("vault", "GET", f"/v1/cases/{cid}", token=lab.login(who))
            if st == 200:
                return who, d
            if st in (0, 503):
                raise HTTPException(503, "the vault or controller is not available")
        raise HTTPException(404, "no such case")

    @app.get("/api/v1/overview", response_model=Overview, tags=["dashboard"], operation_id="getOverview", **r)
    def overview():
        s, k = lab.status(), lab.counters()
        last = max(c.runs, default=None)
        sv = [{"name": w["name"], "role": ROLES[w["name"]], "state": w["status"], "health": s["health"].get(w["name"], "ok" if w["name"] == "monitor" and s["monitor_ok"] else "down"), "key_id": w["kid"], "incident_id": w["incident"], "can_quarantine": w["name"] in PAY_NODES}
              for w in s["workloads"]]
        return {"ready": s["monitor_ok"] and all(x["state"] == "ACTIVE" and x["health"] == "ok" for x in sv), "policy_name": s["policy"]["name"], "policy_version": s["policy"]["version"], "policy_digest": s["policy"]["digest"], "signature_algorithm": SIG_ALG, "key_exchange_algorithm": KEM_ALG,
                "encryption_algorithm": "AES-256-GCM", "release_verified": image_digest(HOME / "release") == lab.manifest()["image_digest"], "evidence_records": lab.last_event(), "ledger_entries": lab.entries(),
                "packets_refused": sum(v for n, v in k.items() if n.startswith("deny")), "packets_quarantined": k["quarantine_in"] + k["quarantine_out"], "tenants": sorted(lab.policy()["tenants"]), "services": sv,
                "incidents": [{"incident_id": i["id"], "target": i["target"], "status": "closed" if i["closed"] else "contained", "opened_utc": iso(i["opened"]), "closed_utc": i["closed"] and iso(i["closed"])} for i in s["incidents"]], "last_run": last and c.summary(last)}

    @app.get("/api/v1/attacks", response_model=list[Attack], tags=["attacks"], operation_id="listAttacks", **r)
    def attacks():
        from .cases import CATALOG
        last = {x["test_id"]: (x["status"], rid) for rid in sorted(c.runs) for x in c.runs[rid]["results"]}
        return [{**a, "last_status": last.get(i, ("NOT_RUN", None))[0], "last_run_id": last.get(i, (0, None))[1]} for i, a in CATALOG.items()]

    @app.post("/api/v1/runs", response_model=RunSummary, status_code=202, tags=["attacks"], operation_id="startRun", **r)
    def start(b: StartRun):
        """Starts live attacks and returns at once. Follow them on /stream or poll /runs/{run_id}. Only one run at a time."""
        try:
            return c.summary(c.start(b.attacks))
        except LabError as e:
            raise HTTPException(422, str(e)) from e

    @app.get("/api/v1/runs", response_model=list[RunSummary], tags=["attacks"], operation_id="listRuns", **r)
    def runs():
        return [c.summary(i) for i in sorted(c.runs, reverse=True)]

    @app.get("/api/v1/runs/{run_id}", response_model=Run, tags=["attacks"], operation_id="getRun", **r)
    def run(run_id: Ref):
        if run_id not in c.runs:
            raise HTTPException(404, "no such run")
        return {**c.summary(run_id), "results": [result(x) for x in c.runs[run_id]["results"]]}

    @app.get("/api/v1/evidence", response_model=EvidencePage, tags=["evidence"], operation_id="listEvidence", **r)
    def ev_list(after: Annotated[int, Query(ge=0, description="Return records after this cursor. 0 means the most recent ones")] = 0, limit: Annotated[int, Query(ge=1, le=200)] = 50):
        last = lab.last_event()
        d = lab.client("vault", "admin", "observer").ok("GET", f"/v1/tail?after={after or max(0, last - limit)}&limit={limit}")
        return {"items": [evidence(e) for e in d["items"]], "cursor": d["items"][-1]["n"] if d["items"] else last}

    @app.get("/api/v1/evidence/{evidence_id}", response_model=EvidenceDetail, tags=["evidence"], operation_id="getEvidence", **r)
    def ev_one(evidence_id: Annotated[str, P(pattern=r"^EV-\d{6,9}$")]):
        n = int(evidence_id[3:])
        d = lab.client("vault", "admin", "observer").ok("GET", f"/v1/tail?after={n - 1}&limit=1")["items"]
        if not d or d[0]["id"] != evidence_id:
            raise HTTPException(404, "no such record")
        return evidence(d[0], detail=True)

    @app.get("/api/v1/cases", response_model=list[CaseRow], tags=["cases"], operation_id="listCases", **r)
    def cases():
        from .cli import investigators
        rows = {x["case_id"]: x for who in investigators(lab) for x in lab.api("vault", "GET", "/v1/cases", token=lab.login(who))[1].get("cases", [])}
        return [{"case_id": x["case_id"], "type": kind_of(x["case_id"]), "tenant": x["tenant"], "opened_utc": x["opened"]} for x in sorted(rows.values(), key=lambda x: x["opened"], reverse=True)[:200]]

    @app.get("/api/v1/cases/{case_id}", response_model=Case, tags=["cases"], operation_id="getCase", **r)
    def case(case_id: Ref):
        _, d = reader(case_id)
        ref = case_id.removeprefix("CASE-")
        link = {"tx_id": None, "incident_id": ref} if kind_of(case_id) == "incident" else {"tx_id": ref, "incident_id": None}
        return {"case_id": case_id, "type": kind_of(case_id), "intact": d["intact"], "gaps": d["gaps"], "findings": d["summary"], "timeline": [{"event_utc": t["event_utc"], "source": t["source"], "text": t["text"], "evidence_id": t["id"], "flags": t["flags"]} for t in d["timeline"]],
                "evidence": [evidence({**e, **link}) for e in d["evidence"]]}

    @app.post("/api/v1/cases/{case_id}/ask", response_model=Answer, tags=["cases"], operation_id="askCase", **r)
    def ask(case_id: Ref, b: Question):
        who, _ = reader(case_id)
        st, a = lab.api("vault", "POST", f"/v1/cases/{case_id}/ask", {"question": b.question}, lab.login(who))
        if st != 200:
            raise HTTPException(503, str(a["detail"]))
        return {"status": a["status"], "answer": a["answer"], "citations": a["citations"], "reason": a.get("reason"), "gaps": a["gaps"]}

    @app.get("/api/v1/cases/{case_id}/handoff", tags=["cases"], operation_id="downloadHandoff", response_class=Response, **{**r, "responses": {**errors, 200: {"description": "The sealed case file, to save as it is", "content": {"application/json": {"schema": {"type": "object"}}}}}})
    def handoff(case_id: Ref):
        who, _ = reader(case_id)
        st, d = lab.api("vault", "GET", f"/v1/cases/{case_id}/export", token=lab.login(who))
        if st != 200:
            raise HTTPException(409, str(d["detail"]))
        return Response(canonical(d), media_type="application/json", headers={"content-disposition": f'attachment; filename="{case_id}.handoff.json"'})

    @app.get("/api/v1/trace/{ref}", response_model=Trace, tags=["cases"], operation_id="getTrace", **r)
    def trace(ref: Ref):
        """Every handoff between services for one payment (TX-...) or incident (INC-...), as a list and as a graph."""
        h = handoffs(lab, ref)
        if not h:
            raise HTTPException(404, "nothing is recorded about this ID")
        names = list(dict.fromkeys(n for x in h for n in (x["sender"], x["receiver"])))
        return {"ref": ref, "handoffs": h, "nodes": [{"id": n, "kind": "service" if n in NET else "party"} for n in names], "edges": [{"source": x["sender"], "target": x["receiver"], "label": x["item"], "evidence_id": x["evidence_id"]} for x in h]}

    @app.get("/api/v1/verify", response_model=list[Verification], tags=["verification"], operation_id="verifyLive", **r)
    def verify_live():
        """Re-checks the whole evidence vault and the ledger file now."""
        v, b = lab.client("vault", "admin", "observer").ok("GET", "/v1/verify"), verify_ledger(HOME / "state/ledger/ledger.db", lab.trust)
        return [{"status": v["status"], "checked": f"evidence vault, {v['records']} records", "problems": v["problems"]}, {"status": "TAMPERED" if b else "VALID", "checked": f"ledger, {lab.entries()} entries", "problems": b}]

    @app.post("/api/v1/verify", response_model=Verification, tags=["verification"], operation_id="verifyFile", **r)
    async def verify_file(request: Request, _doc: Annotated[dict | None, Body(description="The handoff file, sent exactly as it was saved")] = None):
        from .vault import verify_handoff
        raw = await request.body()
        if len(raw) > 5_000_000:
            raise HTTPException(422, "the file is too large")
        bad = verify_handoff(raw, lab.trust, lab.trust("vault"))
        return {"status": "TAMPERED" if bad else "VALID", "checked": f"handoff file, {len(raw)} bytes", "problems": bad[:20]}

    @app.get("/api/v1/controls", response_model=list[Control], tags=["dashboard"], operation_id="listControls", **r)
    def controls():
        from importlib.resources import files
        return json.loads((files("sentinel") / "cases/controls.json").read_text(encoding="utf-8"))

    @app.get("/api/v1/customers", response_model=list[Customer], tags=["hands-on"], operation_id="listCustomers", **r)
    def customers():
        return [view(u) for u, d in lab.users().items() if d["role"] == "user" and not re.match(r"U-(B0|NET|AUTH|AZ|WEB|API|BR|PAY|LED|DB|NODE|SC|ML|RAG|EV|CTRL|REC|E2E|REH)", u)]

    def view(u):
        return {"id": u, "tenant": lab.users()[u]["tenant"], "inr_minor": lab.balance(u, "INR"), "btc_minor": lab.balance(u, "BTC")}

    @app.post("/api/v1/customers", response_model=Customer, status_code=201, tags=["hands-on"], operation_id="createCustomer", **{**r, "dependencies": [Depends(auth), Depends(free)]})
    def customer(b: NewCustomer):
        """A synthetic customer with INR 10,000, 0.07 BTC and an ordinary payment history."""
        if b.tenant not in lab.policy()["tenants"]:
            raise HTTPException(422, "no such tenant")
        if b.id in lab.users():
            raise HTTPException(409, "this customer exists")
        lab.user(b.id, b.tenant, btc=7_000_000, inr=1_000_000, history=True)
        return view(b.id)

    @app.post("/api/v1/payments", response_model=Payment, tags=["hands-on"], operation_id="makePayment", **{**r, "dependencies": [Depends(auth), Depends(free)]})
    def payment(b: NewPayment):
        """A real pass through the whole layer with synthetic money. HELD and DENIED are normal answers, not errors."""
        if lab.users().get(b.customer_id, {}).get("role") != "user":
            raise HTTPException(404, "no such customer")
        st, x = lab.pay(b.customer_id, b.asset, b.amount_minor, b.recipient_id, node=b.node, device="D-" + secrets.token_hex(3) + "0" if b.new_device else None)
        if st != 200:
            raise HTTPException(503 if st in (0, 503) else 422, str(x["detail"]))
        d = x["decision"]
        return {"tx_id": x["tx_id"], "case_id": f"CASE-{x['tx_id']}", "state": x["state"], "note": x["note"], "amount_text": money(b.asset, b.amount_minor), "recipient_id": x["recipient_id"], "risk_score": d and d["risk_score"], "decision": d and d["decision"], "balance_minor": lab.balance(b.customer_id, b.asset)}

    @app.post("/api/v1/nodes/{node}/quarantine", response_model=Containment, tags=["hands-on"], operation_id="quarantineNode", **{**r, "dependencies": [Depends(auth), Depends(free)]})
    def quarantine(node: Literal["pay-a", "pay-b"]):
        """Isolates a node at the firewall, revokes its key, then probes it from inside."""
        st, x = lab.api("controller", "POST", "/v1/quarantine", {"target": node, "reason": "console request"}, lab.login("admin-1", fresh=True))
        if st != 200:
            raise HTTPException(409, str(x["detail"]))
        p = lab.probe([(node, s, None, False) for s in NET if s not in (node, "monitor")], x["incident_id"])
        return {"incident_id": x["incident_id"], "enforced_in_ms": x.get("enforced_in_ms"), "probes": [{"source": y["from"], "target": y["to"], "reached": y["reached"], "expected": y["expected"]} for y in p]}

    @app.post("/api/v1/nodes/{node}/release", response_model=Release, tags=["hands-on"], operation_id="releaseNode", **{**r, "dependencies": [Depends(auth), Depends(free)]})
    def release(node: Literal["pay-a", "pay-b"]):
        """Rebuilds the node from the signed image with a new key, then releases it with two administrators. Takes a few seconds."""
        if next(w for w in lab.status()["workloads"] if w["name"] == node)["status"] != "QUARANTINED":
            raise HTTPException(409, "the node is not quarantined")
        lab.rebuild(node)
        x = lab.release(node)
        return {"node": node, "released": x["released"], "checks": x["checks"]}

    @app.post("/api/v1/stream-ticket", response_model=Ticket, tags=["live"], operation_id="createStreamTicket", **r)
    def ticket():
        """Browsers' EventSource cannot send a token, so ask for a one-time ticket first."""
        t = secrets.token_urlsafe(24)
        c.tickets = {k: v for k, v in c.tickets.items() if v > time.time()} | {t: time.time() + 30}
        return {"ticket": t}

    @app.get("/api/v1/stream", tags=["live"], operation_id="stream", response_class=StreamingResponse,
             responses={200: {"description": "Server-sent events. Each `data:` line is one StreamMessage", "content": {"text/event-stream": {"schema": {"$ref": "#/components/schemas/StreamMessage"}}}}, 401: {"model": Problem, "description": "The ticket is missing, used or expired"}})
    async def stream(ticket: str):
        if c.tickets.pop(ticket, 0) < time.time():
            raise HTTPException(401, "ask for a new ticket")
        q = queue.Queue(maxsize=1000)
        c.subs.add(q)

        async def out():
            quiet = 0
            try:
                yield "retry: 3000\n\n"
                while q in c.subs:
                    try:
                        yield f"data: {q.get_nowait()}\n\n"
                        quiet = 0
                    except queue.Empty:
                        await asyncio.sleep(0.1)
                        quiet += 1
                        if quiet >= 100:
                            yield 'data: {"type":"ping"}\n\n'
                            quiet = 0
            finally:
                c.subs.discard(q)
        return StreamingResponse(out(), media_type="text/event-stream", headers={"cache-control": "no-store"})

    make = app.openapi

    def openapi():
        d = make()
        s = d["components"]["schemas"]
        if "StreamMessage" not in s:
            extra = StreamMessage.model_json_schema(ref_template="#/components/schemas/{model}")
            for k, v in extra.pop("$defs", {}).items():
                s.setdefault(k, v)
            s["StreamMessage"] = extra
            d["components"]["securitySchemes"] = {"consoleToken": {"type": "http", "scheme": "bearer", "description": "Printed by `vajra serve`"}}
            for path, item in d["paths"].items():
                for op in item.values():
                    op["security"] = [] if path.endswith("/stream") else [{"consoleToken": []}]
            d["servers"] = [{"url": "http://127.0.0.1:8700", "description": "The operator's own machine"}]
        return d
    app.openapi = openapi
    return app


PASSES = {"payment_requested": ("customer", "{s}", "payment request"), "risk_scored": ("{n}", "risk", "request to be scored"), "policy_checked": ("risk", "risk", "score checked against the signed policy"), "decision_signed": ("risk", "{n}", "signed decision"),
          "settled": ("{n}", "ledger", "decision to be settled"), "settlement_refused": ("{n}", "ledger", "decision to be settled"), "settlement_repeated": ("{n}", "ledger", "the same decision again"), "payment_state": ("{s}", "customer", "outcome"),
          "approval_recorded": ("approver", "risk", "approval"), "ledger_observed": ("observer", "vault", "independent ledger reading"), "incident_opened": ("monitor", "controller", "signal"), "quarantine_enforced": ("controller", "firewall", "isolation order"),
          "probe_result": ("observer", "vault", "independent probes"), "snapshot_kept": ("deployer", "vault", "fingerprint of the old node"), "workload_enrolled": ("deployer", "controller", "rebuilt node"), "release_requested": ("administrator", "controller", "release request"), "release_done": ("administrator", "controller", "second approval")}


def handoffs(lab, ref) -> list[dict]:
    ref = ref.upper().removeprefix("CASE-")
    ev = lab.events(**{"incident_id" if ref.startswith("INC-") else "tx_id": ref})
    node = next((e["source"] for e in ev if e["source"] in PAY_NODES), "pay")
    out = []
    for e in ev:
        if e["kind"] in PASSES:
            a, b, what = (x.format(s=e["source"], n=node) for x in PASSES[e["kind"]])
            if e["kind"] == "incident_opened" and e["data"]:
                a = e["data"].get("signal_from", a)
            out.append({"at_utc": e["event_utc"], "sender": a, "receiver": b, "item": what, "result": e["text"], "evidence_id": e["id"], "sha256": e["sha256"]})
    return out


def serve(host, port, token, origins):
    import uvicorn
    lab = Lab()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    uvicorn.run(build(lab, token, origins), host=host, port=port, log_level="warning", server_header=False, timeout_graceful_shutdown=2)
