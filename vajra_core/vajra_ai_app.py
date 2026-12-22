"""VAJRA AI Core: risk decisions, entity graph and tamper-evident case packs.

    uvicorn vajra_ai_app:app --host 127.0.0.1 --port 8000

POST /evaluate              decide on one payment: ALLOW, HOLD or DENY, with a signed token
GET  /case/{tx_id}          the case pack
POST /case/{tx_id}/ask      ask about the case; cited answer or INSUFFICIENT_EVIDENCE
POST /case/{tx_id}/verify   VALID or TAMPERED
Only a signed, unexpired ALLOW may be debited. An error, a timeout, HOLD or DENY must never be.
"""
from __future__ import annotations

import csv
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

import joblib
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictInt, StrictStr

from assistant import Assistant
from features import DIGEST_FIELDS, BadRequest, EngineState, clean, parse_time, request_digest
from forensics import build_pack, canonical, iso, load_strict, make_token, money, seal, verify_manifest, verify_pack

HERE = Path(__file__).resolve().parent
log = logging.getLogger("vajra")
POLICY = {"version": "vajra-policy-1", "inr_ceiling_minor": 500_000, "btc_ceiling_minor": 1_000_000}   # INR 5,000 / 0.01 BTC
MAX_BODY = 2_000_000

Id = Annotated[str, Field(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")]


class Transaction(BaseModel):
    """Same fields as demo_fixtures.json; unknown fields such as "note" are ignored."""
    tx_id: Id
    request_id: Id
    asset: Annotated[str, Field(strict=True, max_length=8)]
    amount_minor: StrictInt | StrictStr
    sender_id: Id
    recipient_id: Id | None = None
    device_id: Id | None = None
    session_id: Id | None = None
    created_at_utc: StrictInt | Annotated[str, Field(strict=True, max_length=40)]
    expires_at_utc: StrictInt | Annotated[str, Field(strict=True, max_length=40)]
    request_digest: Annotated[str, Field(strict=True, max_length=128)] | None = None


class Question(BaseModel):
    question: Annotated[str, Field(strict=True, min_length=1, max_length=500)]


def load_key(name: str, folder: Path) -> bytes:
    """From the environment, or generated once and kept in the state folder."""
    if v := os.environ.get(name):
        if len(v) < 32:
            raise RuntimeError(f"{name} must be at least 32 characters")
        return v.encode()
    f = folder / f"{name.lower()}.key"
    if not f.exists():
        with os.fdopen(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
            h.write(secrets.token_hex(32))
    return f.read_text().strip().encode()


class Engine:
    def __init__(self, state_dir, seed_csv, model_path, clock):
        folder = Path(state_dir)
        folder.mkdir(parents=True, exist_ok=True)
        self.clock, self.lock = clock, threading.RLock()
        self.token_key, self.case_key = load_key("VAJRA_TOKEN_KEY", folder), load_key("VAJRA_CASE_KEY", folder)
        self.assistant = Assistant()
        try:
            self.model = joblib.load(model_path)
        except Exception:                                  # without a model every payment is held, never waved through
            log.exception("model could not be loaded; every payment will be held")
            self.model = None
        self.db = sqlite3.connect(folder / "vajra_ai.db", check_same_thread=False)
        self.db.executescript("""PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS payments(seq INTEGER PRIMARY KEY, tx_id TEXT UNIQUE NOT NULL, sender_id TEXT NOT NULL,
              received REAL NOT NULL, raw TEXT NOT NULL, digest TEXT NOT NULL, decision TEXT NOT NULL, response TEXT);
            CREATE INDEX IF NOT EXISTS by_sender ON payments(sender_id, received);
            CREATE TABLE IF NOT EXISTS cases(tx_id TEXT PRIMARY KEY, pack TEXT NOT NULL);""")
        if seed_csv and not self.db.execute("SELECT 1 FROM payments LIMIT 1").fetchone():
            self._seed(Path(seed_csv))
        self._rebuild()
        if self.model:                                     # first call loads the trees; do it before serving
            r = clean({"tx_id": "warm", "asset": "INR", "amount_minor": 1, "sender_id": "warm", "created_at_utc": iso(0), "expires_at_utc": iso(1)}, 0)
            self.model.score(self.state.features(r))

    def _seed(self, path: Path):
        """History is past, completed activity: it builds the baseline and counts as approved."""
        with open(path, newline="") as f:
            todo = [(parse_time(q["created_at_utc"])[0], q) for q in csv.DictReader(f)]
        with self.db:
            for t, q in sorted(todo, key=lambda x: x[0]):
                raw = {k: (int(q[k]) if k == "amount_minor" and q[k].isdigit() else q[k] or None) for k in (*DIGEST_FIELDS, "request_digest")}
                clean(raw, t)
                self.db.execute("INSERT INTO payments(tx_id, sender_id, received, raw, digest, decision) VALUES(?,?,?,?,?,'ALLOW')",
                                (q["tx_id"], q["sender_id"], t, json.dumps(raw), request_digest(raw)))

    def _rebuild(self):
        """The database is the record; the in-memory history and graph are replayed from it."""
        self.state, self.trusted = EngineState(), set()
        for raw, received, decision in self.db.execute("SELECT raw, received, decision FROM payments ORDER BY seq"):
            self._remember(clean(json.loads(raw), received), decision)

    def _remember(self, r: dict, decision: str):
        self.state.observe(r)
        if decision == "ALLOW":              # a blocked attempt never makes its device or recipient trusted
            for kind in ("device", "recipient"):
                if r[f"{kind}_id"]:
                    self.trusted.add((r["sender_id"], kind, r[f"{kind}_id"]))

    def _rules(self, r: dict, now: float, device_trusted: bool, risk: dict, policy: dict, extra=()) -> list[dict]:
        cap = policy["btc_ceiling_minor" if r["asset"] == "BTC" else "inr_ceiling_minor"]
        amt, over = money(r["asset"], r["amount_minor"]), r["amount_minor"] > cap
        dev = r["device_id"] or "missing"
        ceiling = "BTC_CEILING" if r["asset"] == "BTC" else "INR_CEILING"
        checks = [
            ("DIGEST_MISMATCH", "DENY", r["is_digest_mismatch"], "the request's content does not match its digest"),
            ("REQUEST_EXPIRED", "DENY", now >= r["expires"], f"the request expired at {iso(r['expires'])}"),
            ("EXPIRES_BEFORE_CREATED", "DENY", r["is_expires_before_created"], "the request expires before it was created"),
            ("NON_POSITIVE_AMOUNT", "DENY", r["amount_issue"] == "non_positive", "the amount is zero or negative"),
            ("MISSING_RECIPIENT", "DENY", r["is_missing_recipient"], "the request has no recipient"),
            ("AMBIGUOUS_AMOUNT", "HOLD", r["amount_issue"] == "decimal_string", f"the amount was sent as a decimal; read as {amt}"),
            (ceiling, "HOLD", over, f"{amt} is above the {money(r['asset'], cap)} ceiling"),
            ("CEILING_ON_UNTRUSTED_DEVICE", "DENY", over and not device_trusted, f"the ceiling was exceeded from device {dev}, which has no approved payment for this sender"),
            ("MODEL_HIGH_RISK", "HOLD", bool(risk["ml_hold"]), f"the model's risk score is {risk['risk_score']}, at or above {risk['hold_line']}"),
            ("MODEL_UNAVAILABLE", "HOLD", risk["risk_score"] is None, "the model could not score this payment"),
            *extra,
        ]
        return [{"rule_id": i, "action": a, "triggered": bool(t), "detail": d if t else "not triggered"} for i, a, t, d in checks]

    def _graph(self, r: dict) -> dict:
        g, me = self.state.graph.g, "sender:" + r["sender_id"]
        others = lambda n: sorted(x.split(":", 1)[1] for x in g.adj[n] if x != me) if n in g else []
        dev, rec = others("device:" + r["device_id"]), others("recipient:" + r["recipient_id"])
        return {**self.state.graph.subgraph(r), "sharing_device": dev[:25], "sharing_recipient": rec[:25], "recipient_other_senders": len(rec)}

    def evaluate(self, raw: dict, policy: dict | None = None, extra=()) -> dict:
        """policy replaces the default ceilings; extra is a list of (rule_id, action, triggered, detail) from the caller."""
        policy = policy or POLICY
        t0, digest = time.perf_counter(), request_digest(raw)
        with self.lock:
            old = self.db.execute("SELECT digest, raw, response FROM payments WHERE tx_id=?", (raw["tx_id"],)).fetchone()
            if old:
                if old[0] != digest or json.loads(old[1]) != raw or old[2] is None:
                    raise HTTPException(409, "this tx_id was already used for a different request")
                return {**json.loads(old[2]), "replayed": True}
            now = self.clock()
            r = clean(raw, now)
            base = self.state.baseline(r)
            trust = {f"{k}_trusted": (r["sender_id"], k, r[f"{k}_id"]) in self.trusted for k in ("device", "recipient")}
            feats = self.state.features(r)                 # measured before this payment joins the history
            try:
                risk = self.model.score(feats)
            except Exception:
                log.exception("scoring failed; holding %s", raw["tx_id"])
                risk = {"risk_score": None, "ml_hold": False, "top_factors": []}
            risk = {**risk, "hold_line": 50, "features": {k: round(float(v), 4) for k, v in feats.items()}}
            rules = self._rules(r, now, trust["device_trusted"], risk, policy, extra)
            fired = {x["action"] for x in rules if x["triggered"]}
            decision = "DENY" if "DENY" in fired else "HOLD" if "HOLD" in fired else "ALLOW"
            token = make_token(self.token_key, r["tx_id"], digest, decision, iso(r["expires"]))
            related = []
            for q, at, dec in self.db.execute("SELECT raw, received, decision FROM payments WHERE sender_id=? AND received>=? ORDER BY seq DESC LIMIT 20",
                                          (r["sender_id"], now - 86400)).fetchall()[::-1]:
                p = clean(json.loads(q), at)
                related.append({"tx_id": p["tx_id"], "at_utc": iso(at), "amount": money(p["asset"], p["amount_minor"]),
                                "recipient_id": p["recipient_id"], "device_id": p["device_id"], "decision": dec})
            try:
                self._remember(r, decision)                # history and graph now include this payment
                pack = seal(self.case_key, build_pack(raw, r, base, trust, risk, rules, self._graph(r), related, decision, token, now, policy))
                out = {"tx_id": r["tx_id"], "decision": decision, "risk_score": risk["risk_score"],
                       "triggered_rules": [x["rule_id"] for x in rules if x["triggered"]],
                       "reasons": [x["detail"] for x in rules if x["triggered"]],
                       "token": token, "case_id": pack["case"]["case_id"], "evaluated_at_utc": iso(now), "replayed": False}
                with self.db:
                    self.db.execute("INSERT INTO payments(tx_id, sender_id, received, raw, digest, decision, response) VALUES(?,?,?,?,?,?,?)",
                                    (r["tx_id"], r["sender_id"], now, json.dumps(raw), digest, decision, json.dumps(out)))
                    self.db.execute("INSERT INTO cases VALUES(?,?)", (r["tx_id"], canonical(pack).decode()))
            except Exception:
                self._rebuild()                            # nothing was saved, so memory must not remember it either
                raise
        log.info("%s %s in %.1f ms", r["tx_id"], decision, (time.perf_counter() - t0) * 1000)
        return out

    def stored(self, tx_id: str) -> str:
        with self.lock:
            row = self.db.execute("SELECT pack FROM cases WHERE tx_id=?", (tx_id,)).fetchone()
        if not row:
            raise HTTPException(404, "no case for this tx_id")
        return row[0]

    def verify(self, tx_id: str, body: bytes) -> dict:
        stored = self.stored(tx_id)
        source, body = ("submitted copy", body) if body.strip() else ("stored copy", stored.encode())
        try:
            doc = load_strict(body)
            if isinstance(doc, dict) and set(doc) == {"manifest", "manifest_hmac"}:      # the manifest on its own
                source = "submitted manifest"
                problems = verify_manifest(self.case_key, tx_id, doc)
            else:
                problems = verify_pack(self.case_key, tx_id, doc)
        except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
            problems = ["not a readable case pack"]
        return {"tx_id": tx_id, "status": "TAMPERED" if problems else "VALID", "checked": source, "problems": problems[:20]}

    def ask(self, tx_id: str, question: str) -> dict:
        body = self.stored(tx_id).encode()
        if self.verify(tx_id, b"")["status"] != "VALID":
            return {"tx_id": tx_id, "status": "INSUFFICIENT_EVIDENCE", "answer": "INSUFFICIENT_EVIDENCE", "citations": [],
                    "reason": "the stored evidence failed its integrity check"}
        return {"tx_id": tx_id, **self.assistant.ask(json.loads(body), question)}


def create_app(state_dir=None, seed_csv=None, model_path=None, clock=time.time) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        app.state.engine = Engine(state_dir or os.environ.get("VAJRA_STATE_DIR", HERE / "state"),
                                  seed_csv or os.environ.get("VAJRA_SEED_CSV", HERE / "demo_history.csv"),
                                  model_path or os.environ.get("VAJRA_MODEL", HERE / "model_bundle.joblib"), clock)
        yield
        app.state.engine.db.close()

    app = FastAPI(title="VAJRA AI Core", version="1.0", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def invalid(_, e):                               # say what is wrong without echoing the input back
        return JSONResponse({"detail": [{"field": ".".join(map(str, x["loc"][1:2])), "problem": x["msg"]} for x in e.errors()]}, 422)

    @app.get("/health")
    def health():
        ready = app.state.engine.model is not None
        return {"status": "ok" if ready else "degraded", "model_loaded": ready}

    @app.post("/evaluate")
    def evaluate(tx: Transaction):
        try:
            return app.state.engine.evaluate(tx.model_dump())
        except BadRequest as e:
            raise HTTPException(422, str(e)) from e

    @app.get("/case/{tx_id}")
    def case(tx_id: str):
        return Response(app.state.engine.stored(tx_id), media_type="application/json")

    @app.post("/case/{tx_id}/ask")
    def ask(tx_id: str, q: Question):
        return app.state.engine.ask(tx_id, q.question)

    @app.post("/case/{tx_id}/verify")
    async def verify(tx_id: str, request: Request):
        """Send the exported pack (or its manifest and manifest_hmac) as the body; an empty body checks the stored copy."""
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                raise HTTPException(413, "body too large")
        return await run_in_threadpool(app.state.engine.verify, tx_id, body)

    return app


app = create_app()
