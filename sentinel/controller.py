"""The independent controller: identities, sessions, signed policy, quarantine and release.

It runs in its own network namespace, which every other zone is routed through, and it alone holds CAP_NET_ADMIN there. An
application node has no route to the firewall, no key that the controller accepts for administration, and no way to free itself.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess
import threading
import time
import uuid

from fastapi import HTTPException, Request
from forensics import canonical, iso
from pydantic import BaseModel, ConfigDict, Field

from .common import Db, HOME, NET, PAY_NODES, Service, bearer, log, make_app, now
from .pqc import verify

SESSION_TTL, FAILS, FAIL_WINDOW, HEARTBEAT_MAX = 900, 5, 60, 5.0


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class TenantPolicy(Strict):
    inr_ceiling_minor: int = Field(gt=0, le=10 ** 12)
    btc_ceiling_minor: int = Field(gt=0, le=10 ** 12)
    inr_daily_minor: int = Field(gt=0, le=10 ** 13)
    btc_daily_minor: int = Field(gt=0, le=10 ** 13)
    approvals_required: int = Field(ge=2, le=5)
    decision_ttl_sec: int = Field(ge=5, le=300)
    return_hosts: list[str] = []


class Policy(Strict):
    version: int = Field(ge=1)
    name: str = Field(min_length=1, max_length=64)
    tenants: dict[str, TenantPolicy] = Field(min_length=1)


class PolicyUpdate(Strict):
    policy: dict
    signature: dict


class Login(Strict):
    user: str = Field(max_length=64)
    password: str = Field(max_length=200)


class Gate(Strict):
    peer: str | None = None
    kid: str | None = None
    token: str | None = None


class User(Strict):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,40}$")
    tenant: str
    role: str = Field(pattern="^(user|approver|investigator|admin)$")
    password: str = Field(min_length=8)
    cases: list[str] | None = None


class Enroll(Strict):
    name: str
    kid: str
    image_digest: str


class Signal(Strict):
    type: str = Field(pattern="^(node_compromised|session_compromised|unexpected_process|service_down)$")
    target: str = Field(max_length=80)
    detail: str = Field(default="", max_length=300)


class Target(Strict):
    target: str = Field(max_length=80)
    reason: str = Field(default="", max_length=300)


class Beat(Strict):
    health: dict


def nft(*args) -> str:
    r = subprocess.run(["nft", *args], capture_output=True, text=True, timeout=5)
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:200])
    return r.stdout


class Controller(Service):
    def __init__(self):
        super().__init__("controller")
        self.lock = threading.RLock()
        self.db = Db(self.state / "controller.db", """
            CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, tenant TEXT, role TEXT, salt TEXT, pw TEXT, cases TEXT, enabled INTEGER DEFAULT 1);
            CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, sid TEXT UNIQUE, user TEXT, expires REAL, revoked TEXT);
            CREATE TABLE IF NOT EXISTS fails(user TEXT, at REAL);
            CREATE TABLE IF NOT EXISTS workloads(name TEXT PRIMARY KEY, kid TEXT, image TEXT, status TEXT, incident TEXT, revoked_kids TEXT DEFAULT '[]', enrolled REAL);
            CREATE TABLE IF NOT EXISTS policies(version INTEGER PRIMARY KEY, body TEXT, signature TEXT, at REAL);
            CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, type TEXT, target TEXT, opened REAL, contained REAL, closed REAL, release_by TEXT);
        """, sqlite3.Row)
        self.beat, self.health, self.alarm = 0.0, {}, False
        for w in self.db.execute("SELECT name FROM workloads WHERE status='QUARANTINED'").fetchall():
            self.block(w["name"])                        # quarantine survives a controller restart

    # -------------------------------------------------------------- sessions
    def one(self, sql, *a):
        return self.db.execute(sql, a).fetchone()

    @staticmethod
    def pw(password, salt):
        return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()

    def login(self, user, password):
        t = time.time()
        with self.lock:
            self.db.execute("DELETE FROM fails WHERE at<?", (t - FAIL_WINDOW,))
            n = self.one("SELECT count(*) c FROM fails WHERE user=?", user)["c"]
        if n >= FAILS:
            self.emit("auth_throttled", {"user": user, "recent_failures": n})
            raise HTTPException(429, "too many attempts; wait a minute")
        u = self.one("SELECT * FROM users WHERE id=?", user)
        good = hmac.compare_digest(self.pw(password, u["salt"] if u else "00" * 16), u["pw"] if u else "0" * 128)
        if not (u and good and u["enabled"]):
            self.db.execute("INSERT INTO fails VALUES(?,?)", (user, t))
            self.emit("auth_failed", {"user": user, "recent_failures": n + 1})
            raise HTTPException(401, "wrong user or password")          # the same answer for every kind of failure
        token, sid = secrets.token_urlsafe(32), "S-" + secrets.token_hex(6)
        self.db.execute("INSERT INTO sessions VALUES(?,?,?,?,NULL)", (self.th(token), sid, user, now() + SESSION_TTL))
        self.emit("session_issued", {"user": user, "session": sid, "expires_at_utc": iso(now() + SESSION_TTL)}, tenant=u["tenant"])
        return {"token": token, "session": sid, "expires_in": SESSION_TTL}

    @staticmethod
    def th(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def session(self, token):
        """-> (user, None) or (None, reason)"""
        if not token:
            return None, "no session token"
        s = self.one("SELECT * FROM sessions WHERE hash=?", self.th(token))
        if not s:
            return None, "unknown session token"
        if s["revoked"]:
            return None, f"session {s['sid']} was revoked: {s['revoked']}"
        if now() >= s["expires"]:
            return None, f"session {s['sid']} expired at {iso(s['expires'])}"
        u = self.one("SELECT * FROM users WHERE id=?", s["user"])
        if not u or not u["enabled"]:
            return None, "the account is disabled"
        return {"id": u["id"], "tenant": u["tenant"], "role": u["role"], "session": s["sid"], "cases": json.loads(u["cases"])}, None

    def revoke_session(self, sid, reason):
        cur = self.db.execute("UPDATE sessions SET revoked=? WHERE sid=? AND revoked IS NULL", (reason[:200], sid))
        if not cur.rowcount:
            raise HTTPException(404, "no such active session")
        self.emit("session_revoked", {"session": sid, "reason": reason})

    # -------------------------------------------------------------- policy
    def policy(self):
        r = self.one("SELECT * FROM policies ORDER BY version DESC LIMIT 1")
        return {"policy": json.loads(r["body"]), "signature": json.loads(r["signature"])} if r else None

    def set_policy(self, up: dict, who: str):
        digest = hashlib.sha256(canonical(up["policy"])).hexdigest()
        cur = self.policy()
        have = cur["policy"]["version"] if cur else 0

        def no(why, status=422):
            self.emit("policy_rejected", {"by": who, "why": why, "offered_digest": digest, "active_version": have, "active_digest": hashlib.sha256(canonical(cur["policy"])).hexdigest() if cur else None})
            raise HTTPException(status, f"policy refused: {why}")
        if not verify(self.trust("policy-author"), "policy", canonical(up["policy"]), up["signature"]):
            no("it is not signed by the policy author", 403)
        try:
            p = Policy.model_validate(up["policy"])
        except ValueError:
            no("it is incomplete or invalid")
        if p.version <= have:
            no(f"version {p.version} is not newer than the active version {have}", 409)
        self.db.execute("INSERT INTO policies VALUES(?,?,?,?)", (p.version, canonical(up["policy"]).decode(), json.dumps(up["signature"]), now()))
        self.emit("policy_activated", {"by": who, "version": p.version, "digest": digest, "previous_version": have})
        return {"version": p.version, "digest": digest}

    # -------------------------------------------------------------- containment
    def block(self, name):
        nft("add", "element", "inet", "vajra", "quarantined", "{", NET[name][0], "}")

    def unblock(self, name):
        nft("delete", "element", "inet", "vajra", "quarantined", "{", NET[name][0], "}")

    def rules_digest(self):
        return hashlib.sha256(nft("-s", "list", "table", "inet", "vajra").encode()).hexdigest()

    def workload(self, name):
        w = self.one("SELECT * FROM workloads WHERE name=?", name)
        if not w:
            raise HTTPException(404, "no such workload")
        return w

    def quarantine(self, name, reason, by):
        with self.lock:
            w = self.workload(name)
            if w["status"] == "QUARANTINED":
                return {"incident_id": w["incident"], "already": True}
            t0, inc = time.time(), "INC-" + uuid.uuid4().hex[:8].upper() + "0"
            before = self.rules_digest()
            self.db.execute("INSERT INTO incidents VALUES(?,?,?,?,NULL,NULL,NULL)", (inc, "node_compromised", name, now()))
            self.emit("incident_opened", {"target": name, "reason": reason, "signal_from": by}, incident_id=inc)
            self.block(name)                                               # network first, then identity
            gone = json.loads(w["revoked_kids"]) + [w["kid"]]
            self.db.execute("UPDATE workloads SET status='QUARANTINED', incident=?, revoked_kids=? WHERE name=?", (inc, json.dumps(gone), name))
            self.db.execute("UPDATE incidents SET contained=? WHERE id=?", (now(), inc))
            ms = round((time.time() - t0) * 1000, 1)
            self.emit("quarantine_enforced", {"target": name, "address": NET[name][0], "revoked_key": w["kid"], "rules_digest_before": before,
                                              "rules_digest_after": self.rules_digest(), "enforced_in_ms": ms}, incident_id=inc)
            return {"incident_id": inc, "enforced_in_ms": ms, "already": False}

    def release(self, name, admin):
        """Needs a rebuilt node with a new key, the approved image, a healthy answer, and two different administrators."""
        with self.lock:
            w = self.workload(name)
            if w["status"] != "QUARANTINED":
                raise HTTPException(409, "the workload is not quarantined")
            inc = self.one("SELECT * FROM incidents WHERE id=?", w["incident"])
            approved = json.loads((HOME / "release" / "manifest.json").read_text())["manifest"]["image_digest"]
            checks = {"new_key_enrolled": w["kid"] not in json.loads(w["revoked_kids"]), "approved_image": w["image"] == approved,
                      "healthy": self.probe(name), "policy_active": self.policy() is not None, "monitoring_alive": self.monitor_ok()}
            if not all(checks.values()):
                self.emit("release_refused", {"target": name, "by": admin, "checks": checks}, incident_id=inc["id"])
                raise HTTPException(409, "release refused: " + ", ".join(k for k, v in checks.items() if not v) + " failed")
            if not inc["release_by"] or inc["release_by"] == admin:
                self.db.execute("UPDATE incidents SET release_by=? WHERE id=?", (admin, inc["id"]))
                self.emit("release_requested", {"target": name, "by": admin, "checks": checks, "needs": "a second administrator"}, incident_id=inc["id"])
                return {"released": False, "needs": "a second administrator", "checks": checks}
            self.unblock(name)
            self.db.execute("UPDATE workloads SET status='ACTIVE' WHERE name=?", (name,))
            self.db.execute("UPDATE incidents SET closed=? WHERE id=?", (now(), inc["id"]))
            self.emit("release_done", {"target": name, "by": [inc["release_by"], admin], "checks": checks, "rules_digest": self.rules_digest()}, incident_id=inc["id"])
            return {"released": True, "incident_id": inc["id"], "checks": checks}

    @staticmethod
    def probe(name):
        import urllib.request
        try:
            with urllib.request.urlopen("http://%s:%d/health" % NET[name], timeout=2) as r:
                return json.loads(r.read()).get("status") == "ok"
        except (OSError, ValueError):
            return False

    def monitor_ok(self):
        return time.time() - self.beat < HEARTBEAT_MAX

    def watch_heartbeat(self):
        while True:
            time.sleep(0.5)
            if self.beat and not self.monitor_ok() and not self.alarm:
                self.alarm = True
                self.emit("monitoring_lost", {"last_heartbeat_sec_ago": round(time.time() - self.beat, 1), "effect": "payments are held until it returns"})
            elif self.alarm and self.monitor_ok():
                self.alarm = False
                self.emit("monitoring_restored", {})


def build(c: Controller):
    app = make_app(c, "VAJRA controller")

    def peer(request: Request, *names):
        p, kid = request.state.peer, request.state.kid
        w = c.one("SELECT * FROM workloads WHERE name=?", p) if p else None
        if p not in names or (w and (w["status"] != "ACTIVE" or w["kid"] != kid)):
            c.emit("access_denied", {"what": request.url.path, "why": "service is not allowed or not active", "peer": p})
            raise HTTPException(403, "this service may not call that route")

    def admin(request: Request):
        u, why = c.session(bearer(request))
        if not u or u["role"] != "admin":
            c.emit("access_denied", {"what": request.url.path, "why": why or f"role {u['role']} is not allowed", "user": u and u["id"]})
            raise HTTPException(401 if not u else 403, "administrator session required")
        return u

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "controller"}

    @app.post("/v1/login")
    def login(b: Login):
        return c.login(b.user, b.password)

    @app.post("/v1/gate")
    def gate(b: Gate, request: Request):
        if request.state.peer is None:
            raise HTTPException(403, "services only")
        w = c.one("SELECT * FROM workloads WHERE name=?", request.state.peer)      # the asker must be trusted too
        if not w or w["status"] != "ACTIVE" or w["kid"] != request.state.kid:
            raise HTTPException(403, "the asking service is revoked or quarantined")
        t = c.one("SELECT * FROM workloads WHERE name=?", b.peer) if b.peer else None
        peer_ok = b.peer is None or (bool(t) and t["status"] == "ACTIVE" and t["kid"] == b.kid) or (b.peer in ("deployer", "observer") and b.kid is not None)
        user, why = c.session(b.token) if b.token else (None, None)
        return {"peer_ok": peer_ok, "user": user, "token_error": why, "monitor_ok": c.monitor_ok(), "policy": c.policy()}

    @app.post("/v1/users")
    def add_user(b: User, request: Request):
        peer(request, "deployer")
        salt = os.urandom(16).hex()
        c.db.execute("INSERT OR REPLACE INTO users VALUES(?,?,?,?,?,?,1)", (b.id, b.tenant, b.role, salt, c.pw(b.password, salt), json.dumps(b.cases)))
        return {"id": b.id}

    @app.post("/v1/users/disable")
    def disable(b: Target, request: Request):
        u = admin(request)
        c.db.execute("UPDATE users SET enabled=0 WHERE id=?", (b.target,))
        c.emit("account_disabled", {"user": b.target, "by": u["id"], "reason": b.reason})
        return {"disabled": b.target}

    @app.post("/v1/sessions/revoke")
    def revoke(b: Target, request: Request):
        u = admin(request)
        c.revoke_session(b.target, f"by {u['id']}: {b.reason}")
        return {"revoked": b.target}

    @app.post("/v1/enroll")
    def enroll(b: Enroll, request: Request):
        peer(request, "deployer")
        w = c.one("SELECT * FROM workloads WHERE name=?", b.name)
        if w and b.kid in json.loads(w["revoked_kids"]):
            c.emit("enrol_refused", {"target": b.name, "key": b.kid, "why": "this key was revoked"})
            raise HTTPException(409, "this key was revoked")
        if w:
            c.db.execute("UPDATE workloads SET kid=?, image=?, enrolled=? WHERE name=?", (b.kid, b.image_digest, now(), b.name))
        else:
            c.db.execute("INSERT INTO workloads(name,kid,image,status,enrolled) VALUES(?,?,?,'ACTIVE',?)", (b.name, b.kid, b.image_digest, now()))
        c.emit("workload_enrolled", {"target": b.name, "key": b.kid, "image_digest": b.image_digest}, incident_id=w["incident"] if w and w["status"] != "ACTIVE" else None)
        return {"enrolled": b.name}

    @app.post("/v1/signal")
    def signal(b: Signal, request: Request):
        peer(request, "monitor", "deployer")
        who = request.state.peer
        if b.type == "session_compromised":
            c.revoke_session(b.target, f"risk signal from {who}: {b.detail}")
            return {"contained": "session"}
        if b.type in ("node_compromised", "unexpected_process") and b.target in PAY_NODES:
            return {"contained": "node", **c.quarantine(b.target, f"{b.type}: {b.detail}", who)}
        c.emit("alert", {"type": b.type, "target": b.target, "detail": b.detail, "signal_from": who})
        return {"contained": None}

    @app.post("/v1/quarantine")
    def quarantine(b: Target, request: Request):
        u = admin(request)
        return c.quarantine(b.target, b.reason, u["id"])

    @app.post("/v1/release")
    def release(b: Target, request: Request):
        return c.release(b.target, admin(request)["id"])

    @app.post("/v1/policy")
    def set_policy(b: PolicyUpdate, request: Request):
        who = "deployer" if request.state.peer == "deployer" and not c.policy() else admin(request)["id"]
        return c.set_policy(b.model_dump(), who)

    @app.post("/v1/heartbeat")
    def heartbeat(b: Beat, request: Request):
        peer(request, "monitor")
        c.beat, c.health = time.time(), b.health
        return {"ok": True}

    @app.get("/v1/status")
    def status(request: Request):
        if request.state.peer not in ("deployer", "monitor"):
            admin(request)
        p = c.policy()
        return {"workloads": [{k: w[k] for k in ("name", "kid", "status", "incident")} for w in c.db.execute("SELECT * FROM workloads ORDER BY name")],
                "incidents": [dict(i) for i in c.db.execute("SELECT * FROM incidents ORDER BY opened DESC LIMIT 20")],
                "policy": p and {"version": p["policy"]["version"], "name": p["policy"]["name"], "digest": hashlib.sha256(canonical(p["policy"])).hexdigest()},
                "monitor_ok": c.monitor_ok(), "health": c.health}
    return app


def main():
    c = Controller()
    threading.Thread(target=c.watch_heartbeat, daemon=True).start()
    log.info("controller ready")
    c.serve(build(c), anonymous=True)


if __name__ == "__main__":
    main()
