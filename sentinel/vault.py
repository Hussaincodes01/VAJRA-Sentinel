"""The evidence vault: independent collection, encrypted storage, signed chain of custody, and case-scoped answers.

Every record is kept exactly as received, hashed, encrypted under a key wrapped with X25519 + ML-KEM-768, and entered in an
append-only audit chain signed with Ed25519 + ML-DSA-65. The vault proves what was recorded and that it has not changed since.
It cannot prove that an honest-looking source told the truth, so cases compare several independent sources.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from datetime import datetime

from assistant import Assistant
from fastapi import HTTPException, Request
from forensics import ABSTAIN, canonical, iso, load_strict
from pydantic import BaseModel, ConfigDict, Field

from .common import Db, Service, bearer, log, make_app, now
from .facts import INSTRUCTION, headline, sentences
from .pqc import b64, decrypt, encapsulate, encrypt, key_id, merkle, merkle_ok, unb64, verify

NOT_RECORDED = re.compile(r"\breceipt (number|no|id)|\bip address|\blocation\b|phone number|real name|\bemail|password|private key|secret|\b(control|layer|check|ctrl|c)\s*(number\s*)?\d+", re.I)
SKEW, MAX_UPLOAD = 5.0, 100_000
TYPES = {".txt": None, ".log": None, ".csv": None, ".json": None, ".png": b"\x89PNG", ".pdf": b"%PDF"}
EXPECTED = {"decision_signed": "no signed decision is recorded", "risk_scored": "no risk score is recorded", "policy_checked": "no policy check is recorded"}


class Items(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[dict] = Field(max_length=100)


class Ask(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=1, max_length=500)


class Upload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str = Field(max_length=100)
    content: str


def audit_hash(e: dict) -> str:
    return hashlib.sha256(canonical({k: e[k] for k in ("seq", "at_utc", "action", "actor", "evidence_id", "sha256", "prev")})).hexdigest()


class Vault(Service):
    def __init__(self):
        super().__init__("vault")
        self.lock = threading.RLock()
        self.db = Db(self.state / "vault.db", """
            CREATE TABLE IF NOT EXISTS evidence(n INTEGER PRIMARY KEY, id TEXT UNIQUE, event_id TEXT UNIQUE, tx TEXT, incident TEXT, tenant TEXT, source TEXT, subject TEXT, status TEXT, flags TEXT,
              kind TEXT, event_utc TEXT, ingest_utc TEXT, sha256 TEXT, wrapped TEXT, blob BLOB);
            CREATE INDEX IF NOT EXISTS by_tx ON evidence(tx); CREATE INDEX IF NOT EXISTS by_inc ON evidence(incident);
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at_utc TEXT, action TEXT, actor TEXT, evidence_id TEXT, sha256 TEXT, prev TEXT, hash TEXT, sig TEXT);
            CREATE TABLE IF NOT EXISTS seqs(source TEXT, kid TEXT, last INTEGER, PRIMARY KEY(source, kid));
            CREATE TABLE IF NOT EXISTS checkpoints(n INTEGER PRIMARY KEY, body TEXT, sig TEXT);
            CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, tenant TEXT, owner TEXT, opened TEXT);""")
        self.assistant = Assistant()

    # -------------------------------------------------------------- custody
    def audit(self, action, actor, evidence_id=None, sha=None):
        with self.lock:
            last = self.db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone() or (0, "0" * 64)
            e = {"seq": last[0] + 1, "at_utc": iso(now()), "action": action, "actor": actor, "evidence_id": evidence_id, "sha256": sha, "prev": last[1]}
            h = audit_hash(e)
            self.db.execute("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?)", (*e.values(), h, json.dumps(self.key.sign("audit", h.encode()))))

    def store(self, raw: bytes, peer, status, flags, ev):
        n = (self.db.execute("SELECT max(n) FROM evidence").fetchone()[0] or 0) + 1
        eid, sha = f"EV-{n:06d}", hashlib.sha256(raw).hexdigest()
        wrapped, k = encapsulate(self.kem.public, b"vault")
        d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        s = lambda v: str(v)[:80] if v is not None else None
        self.db.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            n, eid, s(ev.get("event_id")) if status != "untrusted" else os.urandom(8).hex(), s(ev.get("tx_id")), s(ev.get("incident_id")), s(ev.get("tenant")), peer,
            s(d.get("target") or d.get("peer") or d.get("via")), status, json.dumps(flags), s(ev.get("kind")), s(ev.get("event_utc")), iso(now()), sha, json.dumps(wrapped), encrypt(k, raw, eid.encode())))
        self.audit("ingest", peer, eid, sha)
        if status == "verified":
            if ev.get("kind") == "payment_requested":
                self.db.execute("INSERT OR IGNORE INTO cases VALUES(?,?,?,?)", (f"CASE-{ev['tx_id']}", ev["tenant"], d["intent"]["sender_id"], ev["event_utc"]))
            if ev.get("kind") == "incident_opened":
                self.db.execute("INSERT OR IGNORE INTO cases VALUES(?,NULL,NULL,?)", (f"CASE-{ev['incident_id']}", ev["event_utc"]))
        return eid

    def ingest(self, items, peer, peer_ok):
        got = []
        with self.lock, self.db.transaction():
            for it in items:
                ev, sig = it.get("event"), it.get("sig")
                if not isinstance(ev, dict):
                    raise HTTPException(422, "each item needs an event")
                raw, flags = canonical(it), []
                old = self.db.execute("SELECT id, sha256 FROM evidence WHERE event_id=?", (str(ev.get("event_id")),)).fetchone()
                if old and old[1] == hashlib.sha256(raw).hexdigest():
                    got.append(old[0])                         # the same record sent again after a crash or timeout
                    continue
                status = "verified"
                if ev.get("source") != peer or not verify(self.trust(peer), "event", canonical(ev), sig) or old:
                    status = "untrusted"
                    flags.append(f"claims to come from {str(ev.get('source'))[:40]} but was sent by {peer}" if ev.get("source") != peer else "conflicts with an earlier record" if old else "its signature does not verify")
                elif peer_ok is False:
                    status = "revoked_source"
                    flags.append("sent by a revoked or quarantined service")
                else:
                    last = self.db.execute("SELECT last FROM seqs WHERE source=? AND kid=?", (peer, sig["kid"])).fetchone()
                    if ev["seq"] != (last[0] if last else 0) + 1:
                        flags.append(f"sequence gap: expected {(last[0] if last else 0) + 1}, got {ev['seq']}")
                    self.db.execute("INSERT OR REPLACE INTO seqs VALUES(?,?,?)", (peer, sig["kid"], ev["seq"]))
                try:
                    off = datetime.fromisoformat(str(ev.get("event_utc")).replace("Z", "+00:00")).timestamp() - now()
                    if off > SKEW or off < -3600:
                        flags.append(f"clock conflict: the event time is {abs(off):.0f} s {'after' if off > 0 else 'before'} arrival")
                except ValueError:
                    flags.append("the event time could not be read")
                got.append(self.store(raw, peer, status, flags, ev))
                if os.environ.get("VAJRA_FAULT") == "crash_during_ingest" and peer != "vault":
                    os._exit(9)                                 # set only by the lab when it starts this process
                if ev.get("source") != peer:
                    conflict = {"authenticated_as": peer, "claimed": str(ev.get("source"))[:40], "evidence_id": got[-1]}
                    threading.Thread(target=self.emit, args=("provenance_conflict", conflict)).start()
        return got

    # -------------------------------------------------------------- reading
    COLS = "n,id,event_id,tx,incident,tenant,source,subject,status,flags,kind,event_utc,ingest_utc,sha256,wrapped,blob"

    def fetch(self, where, *a) -> list[dict]:
        return [dict(zip(self.COLS.split(","), r)) for r in self.db.execute(f"SELECT {self.COLS} FROM evidence WHERE {where} ORDER BY n", a)]

    def open(self, r) -> tuple[bytes | None, str | None]:
        """-> (raw bytes, None) or (None, what is wrong)"""
        try:
            raw = decrypt(self.kem.open(json.loads(r["wrapped"]), b"vault"), r["blob"], r["id"].encode())
        except (ValueError, KeyError, TypeError):
            return None, "decryption failed: the stored bytes were changed"
        if hashlib.sha256(raw).hexdigest() != r["sha256"]:
            return None, "the SHA-256 does not match"
        a = self.db.execute("SELECT seq,at_utc,action,actor,evidence_id,sha256,prev,hash,sig FROM audit WHERE evidence_id=? AND action='ingest'", (r["id"],)).fetchone()
        if not a or a[5] != r["sha256"] or audit_hash(dict(zip(("seq", "at_utc", "action", "actor", "evidence_id", "sha256", "prev"), a))) != a[7] or not verify(self.key.public, "audit", a[7].encode(), json.loads(a[8])):
            return None, "it does not match its signed custody entry"
        ev = json.loads(raw).get("event", {})
        if r["status"] != "untrusted" and any(r[c] != ev.get(e) for c, e in (("tx", "tx_id"), ("incident", "incident_id"), ("tenant", "tenant"), ("kind", "kind"), ("source", "source"))):
            return None, "its index entry was changed"
        return raw, None

    def records(self, cid: str) -> list[dict]:
        ref = cid.removeprefix("CASE-")
        if not ref.startswith("INC-"):
            return self.fetch("tx=?", ref)
        rows = self.fetch("incident=?", ref)
        if not rows:
            return []
        node = next((r["subject"] for r in rows if r["kind"] == "incident_opened"), None)
        end = next((r["n"] for r in rows if r["kind"] == "release_done"), 10 ** 12)
        more = self.fetch("subject=? AND incident IS NULL AND n BETWEEN ? AND ? AND kind IN ('access_denied','settlement_refused','alert')", node, rows[0]["n"] - 20, end)
        return sorted(rows + more, key=lambda r: r["n"])

    def allowed(self, cid, u, what):
        c = self.db.execute("SELECT tenant, owner FROM cases WHERE id=?", (cid,)).fetchone()
        ok = bool(c) and (u["role"] == "user" and c[1] == u["id"] or u["role"] == "investigator" and (cid in u["cases"] if u["cases"] is not None else c[0] in (None, u["tenant"])))
        if not ok:                                                  # the same answer whether or not the case exists
            self.emit("access_denied", {"what": f"case {what}", "why": "no access to this case", "user": u["id"], "resource": cid[:64]}, tenant=u["tenant"])
            raise HTTPException(404, "no such case")
        return c

    def case(self, cid) -> dict:
        ev, bad, facts, kinds = [], [], [], {}
        for r in self.records(cid):
            raw, why = self.open(r)
            item = {k: r[k] for k in ("id", "kind", "source", "status", "event_utc", "ingest_utc", "sha256")} | {"flags": json.loads(r["flags"])}
            if why:
                bad.append({"id": r["id"], "problem": why})
                ev.append({**item, "status": "FAILED_VERIFICATION", "text": why, "data": None})
                continue
            e = json.loads(raw)["event"]
            ss = sentences(r["kind"], e.get("data", {}), r["tx"]) if r["status"] == "verified" else []
            facts += [(t, r["id"], s) for t, s in ss]
            if r["kind"] == "payment_requested" and r["status"] == "verified":
                i = e["data"]["intent"]
                kinds |= {i["recipient_id"].upper(): "recipient", i["device_id"].upper(): "device"}
            ev.append({**item, "text": headline(r["kind"], e.get("data", {})) if r["status"] == "verified" else f"Not used: {'; '.join(item['flags'])}.", "data": e.get("data")})
        have = {x["kind"] for x in ev if x["status"] == "verified"}
        gaps = [v for k, v in EXPECTED.items() if k not in have] if not cid.startswith("CASE-INC-") else []
        gaps += [f"{b['id']} failed verification: {b['problem']}" for b in bad]
        gaps += [f"{x['id']}: {f}" for x in ev for f in x["flags"]]
        ordered = sorted((x for x in ev), key=lambda x: (x["event_utc"], x["id"]))
        return {"case_id": cid, "evidence": ev, "timeline": [{k: x[k] for k in ("event_utc", "ingest_utc", "source", "text", "id", "flags")} for x in ordered], "facts": facts, "gaps": gaps, "kinds": kinds,
                "intact": not bad}

    def checkpoint(self) -> dict:
        with self.lock:
            hashes = [r[0] for r in self.db.execute("SELECT sha256 FROM evidence ORDER BY n")]
            last = self.db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            root, proofs = merkle(hashes)
            body = {"count": len(hashes), "merkle_root": root, "audit_seq": last[0], "audit_head": last[1], "at_utc": iso(now())}
            sig = self.key.sign("checkpoint", canonical(body))
            self.db.execute("INSERT INTO checkpoints(body, sig) VALUES(?,?)", (canonical(body).decode(), json.dumps(sig)))
        return {"body": body, "sig": sig, "proofs": proofs}

    def export(self, cid, actor) -> dict:
        """A self-contained handoff: exact records, hashes, inclusion proofs, custody and one hybrid signature over all of it."""
        c, cp, items = self.case(cid), self.checkpoint(), []
        for r in self.records(cid):
            raw, why = self.open(r)
            if why:
                raise HTTPException(409, f"{r['id']} failed verification; the case cannot be exported as verified")
            items.append({"id": r["id"], "status": r["status"], "flags": json.loads(r["flags"]), "ingest_utc": r["ingest_utc"], "sha256": r["sha256"], "record": json.loads(raw), "proof": cp["proofs"][r["n"] - 1]})
            self.audit("export", actor, r["id"], r["sha256"])
        custody = [dict(zip(("seq", "at_utc", "action", "actor", "evidence_id"), x)) for x in self.db.execute(
            f"SELECT seq, at_utc, action, actor, evidence_id FROM audit WHERE evidence_id IN ({','.join('?' * len(items))}) ORDER BY seq", [i["id"] for i in items])]
        doc = {"format": "vajra-handoff-1", "case_id": cid, "exported_by": actor, "exported_at_utc": iso(now()), "summary": [{"text": t, "evidence_id": e} for _, e, t in c["facts"]],
               "gaps": c["gaps"], "evidence": items, "custody": custody, "checkpoint": {"body": cp["body"], "sig": cp["sig"]}}
        return {**doc, "seal": self.key.sign("handoff", canonical(doc))}

    def full_check(self) -> dict:
        """Walks the whole chain: every custody entry, every record, every checkpoint."""
        bad, prev, roots = [], "0" * 64, []
        for row in self.db.execute("SELECT seq,at_utc,action,actor,evidence_id,sha256,prev,hash,sig FROM audit ORDER BY seq"):
            e = dict(zip(("seq", "at_utc", "action", "actor", "evidence_id", "sha256", "prev"), row))
            if e["prev"] != prev or audit_hash(e) != row[7] or not verify(self.key.public, "audit", row[7].encode(), json.loads(row[8])):
                bad.append(f"custody entry {e['seq']} is broken")
            prev = row[7]
        rows = self.fetch("1=1")
        for r in rows:
            if (why := self.open(r)[1]):
                bad.append(f"{r['id']}: {why}")
        for body, sig in self.db.execute("SELECT body, sig FROM checkpoints ORDER BY n DESC LIMIT 5"):
            b = json.loads(body)
            if not verify(self.key.public, "checkpoint", canonical(b), json.loads(sig)) or merkle([r["sha256"] for r in rows[:b["count"]]])[0] != b["merkle_root"]:
                bad.append("a signed checkpoint does not match the stored evidence")
        return {"status": "TAMPERED" if bad else "VALID", "records": len(rows), "problems": bad[:20]}


def verify_handoff(raw: bytes, trust, vault_key: dict) -> list[str]:
    """Checks an exported case offline, with nothing but the public keys. An empty list means VALID."""
    try:
        d = load_strict(raw)
        if not verify(vault_key, "handoff", canonical({k: v for k, v in d.items() if k != "seal"}), d["seal"]):
            return ["the vault's signature does not match this file"]
        bad, cp = [], d["checkpoint"]
        if not verify(vault_key, "checkpoint", canonical(cp["body"]), cp["sig"]):
            bad.append("the checkpoint signature is not valid")
        for i in d["evidence"]:
            if hashlib.sha256(canonical(i["record"])).hexdigest() != i["sha256"]:
                bad.append(f"{i['id']}: the SHA-256 does not match")
            if not merkle_ok(i["sha256"], i["proof"], cp["body"]["merkle_root"]):
                bad.append(f"{i['id']}: it is not part of the signed checkpoint")
            ev, sig = i["record"]["event"], i["record"]["sig"]
            pub = trust.by_kid(sig["kid"]) if i["status"] == "verified" else None
            if i["status"] == "verified" and not (pub and verify(pub, "event", canonical(ev), sig)):
                bad.append(f"{i['id']}: the source's own signature does not verify")
        return bad
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return ["not a readable handoff file"]


def build(v: Vault):
    app = make_app(v, "VAJRA vault")

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "vault"}

    @app.post("/v1/events")
    def events(b: Items, request: Request):
        peer = request.state.peer
        if peer is None:
            v.emit("access_denied", {"what": "/v1/events", "why": "a service identity is required"})
            raise HTTPException(403, "services only")
        try:
            v.gate(request, ttl=0 if peer in ("pay-a", "pay-b") else 1.0)
            ok = True
        except HTTPException as e:
            ok = False if e.status_code == 403 else None            # controller away: keep the evidence anyway
        return {"stored": v.ingest(b.items, peer, ok)}

    def who(request):
        return v.user(request, bearer(request), "user", "investigator")

    @app.get("/v1/cases")
    def cases(request: Request):
        u = who(request)
        rows = v.db.execute("SELECT id, tenant, owner, opened FROM cases ORDER BY opened DESC").fetchall()
        mine = [r for r in rows if (u["role"] == "user" and r[2] == u["id"]) or (u["role"] == "investigator" and (r[0] in u["cases"] if u["cases"] is not None else r[1] in (None, u["tenant"])))]
        return {"cases": [{"case_id": r[0], "tenant": r[1], "opened": r[3]} for r in mine[:100]]}

    @app.get("/v1/cases/{cid}")
    def case(cid: str, request: Request):
        u = who(request)
        v.allowed(cid, u, "read")
        v.audit("read case", u["id"], cid)
        c = v.case(cid)
        return {k: c[k] for k in ("case_id", "evidence", "timeline", "gaps", "intact")} | {"summary": [{"text": t, "evidence_id": e} for _, e, t in c["facts"]]}

    @app.get("/v1/cases/{cid}/evidence/{eid}")
    def evidence(cid: str, eid: str, request: Request):
        u = who(request)
        v.allowed(cid, u, "evidence")
        r = next((r for r in v.records(cid) if r["id"] == eid), None)
        if not r:
            raise HTTPException(404, "no such evidence in this case")
        raw, why = v.open(r)
        v.audit("read", u["id"], eid, r["sha256"])
        if why:
            raise HTTPException(409, f"{eid} failed verification: {why}")
        return {"id": eid, "status": r["status"], "sha256": r["sha256"], "record": json.loads(raw)}

    @app.post("/v1/cases/{cid}/ask")
    def ask(cid: str, b: Ask, request: Request):
        u = who(request)
        v.allowed(cid, u, "question")
        c, doubtful = v.case(cid), bool(INSTRUCTION.search(b.question))
        body = canonical([[x["id"], x["data"]] for x in c["evidence"] if x["status"] == "verified"]).decode().upper()
        ref = cid.removeprefix("CASE-").upper()
        out = {"status": ABSTAIN, "answer": ABSTAIN, "citations": [], "reason": "this assistant only reads evidence; it cannot act or change its rules"} if doubtful else \
            v.assistant.answer(b.question, c["facts"], body, c["kinds"], {ref, cid.upper()}, ref, not_recorded=NOT_RECORDED)
        out["gaps"] = c["gaps"]
        v.emit("question_answered", {"case": cid, "by": u["id"], "question_sha256": hashlib.sha256(b.question.encode()).hexdigest(), "status": out["status"], "citations": out["citations"], "topic": out.get("topic"), "instruction_like": doubtful}, tenant=u["tenant"])
        return out

    @app.get("/v1/cases/{cid}/export")
    def export(cid: str, request: Request):
        u = who(request)
        v.allowed(cid, u, "export")
        return v.export(cid, u["id"])

    @app.post("/v1/cases/{cid}/upload")
    def upload(cid: str, b: Upload, request: Request):
        u = v.user(request, bearer(request), "investigator")
        tenant = v.allowed(cid, u, "upload")[0]
        ext = os.path.splitext(b.filename)[1].lower()

        def no(why):
            v.emit("access_denied", {"what": "file upload", "why": why, "user": u["id"], "resource": cid}, tenant=u["tenant"])
            raise HTTPException(422, f"upload refused: {why}")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,90}", b.filename) or ext not in TYPES:
            no("this file type or name is not allowed")
        try:
            data = unb64(b.content)
        except ValueError:
            no("the content is not valid base64")
        if not data or len(data) > MAX_UPLOAD:
            no("the file is empty or too large")
        magic = TYPES[ext]
        if magic and not data.startswith(magic) or not magic and (b"\0" in data or data[:2] in (b"MZ", b"#!") or data[:4] in (b"\x7fELF", b"%PDF", b"\x89PNG")):
            no("the content does not match the file type")
        text = "" if magic else data.decode("utf-8", "replace")
        ref = cid.removeprefix("CASE-")
        eid = v.emit("document", {"filename": b.filename, "size": len(data), "content_sha256": hashlib.sha256(data).hexdigest(), "content_b64": b64(data), "uploaded_by": u["id"], "suspicious": bool(INSTRUCTION.search(text))},
                     **({"incident_id": ref} if ref.startswith("INC-") else {"tx_id": ref, "tenant": tenant}))
        return {"stored": eid, "suspicious": bool(INSTRUCTION.search(text))}

    @app.get("/v1/tail")
    def tail(request: Request, after: int = 0, limit: int = 200):
        v.gate(request, only=("deployer", "observer"))
        out = []
        for r in v.fetch(f"n>? AND n<=?", after, after + min(limit, 500)):
            raw, why = v.open(r)
            e = json.loads(raw)["event"] if raw else {}
            out.append({"n": r["n"], "id": r["id"], "kind": r["kind"], "source": r["source"], "status": r["status"], "flags": json.loads(r["flags"]), "tx_id": r["tx"], "incident_id": r["incident"], "event_utc": r["event_utc"],
                        "ingest_utc": r["ingest_utc"], "sha256": r["sha256"], "data": e.get("data"), "text": why or (headline(r["kind"], e.get("data", {})) if r["status"] == "verified" else "; ".join(json.loads(r["flags"])))})
        return {"items": out, "last": v.db.execute("SELECT coalesce(max(n),0) FROM evidence").fetchone()[0]}

    @app.get("/v1/verify")
    def full(request: Request):
        v.gate(request, only=("deployer", "observer"))
        return v.full_check()
    return app


def main():
    v = Vault()
    log.info("vault ready")
    v.serve(build(v), anonymous=True, max_body=400_000)


if __name__ == "__main__":
    main()
