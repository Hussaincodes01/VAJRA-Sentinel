"""Builds and drives the lab: eight services' worth of real isolation on one Linux machine.

Each zone is a network namespace. All of them hang off one router namespace that only the controller can configure, so the
machine's own network is never touched. Each service runs as its own unprivileged system user with no capabilities.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from forensics import canonical

from . import ROOT
from .channel import ChannelError, Refused, SecureClient
from .common import HOME, NET, Outbox, PAY_NODES, Service, Trust, load_keys
from .monitor import UID
from .pqc import KemKey, SigningKey

ROUTER = "vj-controller"
ZONES = {n: ip for n, (ip, _) in NET.items() if n != "controller"} | {"client": "10.77.10.2", "admin": "10.77.11.2", "untrusted": "10.77.12.2", "sink": "10.77.13.2"}
AUTHORITIES = ("deployer", "observer", "policy-author", "release")
CTL = NET["controller"][0]
FLOWS = [("client", "pay-a"), ("client", "pay-b"), ("client", "vault"), ("admin", "vault"), ("admin", "risk"), ("admin", "ledger"),
         *((p, s) for p in PAY_NODES for s in ("risk", "ledger", "vault")), ("risk", "vault"), ("ledger", "vault"), ("monitor", "vault"),
         *(("monitor", s) for s in ("pay-a", "pay-b", "risk", "ledger"))]
TO_CONTROLLER = ("admin", "pay-a", "pay-b", "risk", "ledger", "vault", "monitor")
TENANT = {"inr_ceiling_minor": 500_000, "btc_ceiling_minor": 1_000_000, "inr_daily_minor": 2_500_000, "btc_daily_minor": 5_000_000, "approvals_required": 2,
          "decision_ttl_sec": 20, "return_hosts": ["pay.example.test"]}
POLICY = {"version": 1, "name": "demo-standard", "tenants": {t: TENANT for t in ("exchange", "bank", "board")}}
SHIPPED = ("sentinel", "vajra_core")
MEMORY = 3 * 2 ** 30                                    # address space per service, so that one cannot starve the rest


class LabError(Exception):
    pass


def sh(*a, check=True, **kw):
    r = subprocess.run(a, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise LabError(f"{' '.join(a[:4])}: {r.stderr.strip()[:300]}")
    return r


def ns(zone):
    return ROUTER if zone == "controller" else f"vj-{zone}"


def connect_from(zone):
    """A socket opened inside a zone's network. Namespaces are per thread, so this never affects anything else."""
    def connect(addr, timeout):
        here = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        there = os.open(f"/run/netns/{ns(zone)}", os.O_RDONLY)
        try:
            os.setns(there, os.CLONE_NEWNET)
            try:
                return socket.create_connection(addr, timeout)
            finally:
                os.setns(here, os.CLONE_NEWNET)
        finally:
            os.close(here)
            os.close(there)
    return connect


def image_digest(folder: Path) -> str:
    """One hash over every shipped file, so that any changed byte gives a different image."""
    h = hashlib.sha256()
    for f in sorted(p for d in SHIPPED for p in (folder / d).rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"):
        h.update(f"{f.relative_to(folder)}\0{hashlib.sha256(f.read_bytes()).hexdigest()}\n".encode())
    return h.hexdigest()


class Lab:
    def __init__(self):
        self.pids_file, self.trust = HOME / "pids.json", Trust()
        self._clients, self._observer, self.tokens = {}, None, {}

    # -------------------------------------------------------------- build
    def preflight(self):
        if sys.platform != "linux" or os.geteuid():
            raise LabError("the lab needs Linux and root, because it builds a real firewall. Use sudo, WSL 2, or the Docker command in the README")
        for tool in ("ip", "nft", "setpriv", "prlimit"):
            if not shutil.which(tool):
                raise LabError(f"'{tool}' is missing. On Debian or Ubuntu: apt install iproute2 nftables util-linux")
        if sys.version_info < (3, 12):
            raise LabError("Python 3.12 or newer is needed")
        r = sh("setpriv", f"--reuid={UID['risk']}", f"--regid={UID['risk']}", "--clear-groups", sys.executable, "-c", "import fastapi, lightgbm, cryptography", check=False, cwd="/")
        if r.returncode:
            raise LabError(f"the services' own users cannot run {sys.executable}. Put the virtual environment somewhere every user can read, such as /opt/vajra-venv")

    def up(self, say=lambda s: None):
        self.preflight()
        self.down()
        shutil.rmtree(HOME, ignore_errors=True)
        for d in ("keys", "state", "logs", "runs", "snapshots"):
            (HOME / d).mkdir(parents=True, exist_ok=True)
        os.chmod(HOME, 0o755)
        os.chmod(HOME / "snapshots", 0o700)
        (HOME / "clock").write_text("0")
        say("Creating hybrid keys for every service")
        for n in (*NET, *AUTHORITIES):
            self.new_keys(n)
        say("Building and signing the release")
        self.build_release()
        say("Building ten isolated networks behind a default-deny firewall")
        self.network()
        say("Starting the controller")
        self.start("controller")
        self.wait("controller")
        dep = self.client("controller", "admin", "deployer")
        for n in NET:
            dep.ok("POST", "/v1/enroll", {"name": n, "kid": self.kid(n), "image_digest": self.manifest()["image_digest"]})
        dep.ok("POST", "/v1/policy", self.signed_policy(POLICY))
        say("Starting the vault, ledger, AI risk, two Pay nodes and the monitor")
        for n in ("vault", "ledger", "risk", *PAY_NODES):
            self.start(n)
        for n in ("vault", "ledger", "risk", *PAY_NODES):
            self.wait(n)
        self.start("monitor")
        self.until(lambda: self.status()["monitor_ok"], 15, "the monitoring heartbeat")
        for uid, role, tenant in (("admin-1", "admin", "bank"), ("admin-2", "admin", "bank"), ("inv-1", "investigator", "bank"), ("inv-x", "investigator", "exchange"), ("inv-b", "investigator", "board")):
            self.user(uid, tenant, role)

    def new_keys(self, name):
        d = HOME / "keys" / name
        d.mkdir(parents=True, exist_ok=True)
        s, k = SigningKey(), KemKey()
        for f, v in (("sign.key", s.seed), ("kem.key", k.seed)):
            (d / f).write_bytes(v)
            os.chmod(d / f, 0o400)
            os.chown(d / f, UID.get(name, 0), UID.get(name, 0))
        os.chmod(d, 0o500)
        os.chown(d, UID.get(name, 0), UID.get(name, 0))
        t = json.loads((HOME / "trust.json").read_text()) if (HOME / "trust.json").exists() else {"_history": {}}
        t[name] = {"sign": s.public, "kem": k.public}
        t["_history"][s.kid] = s.public
        (HOME / "trust.tmp").write_text(json.dumps(t))
        os.replace(HOME / "trust.tmp", HOME / "trust.json")

    def kid(self, name):
        return load_keys(name)[0].kid

    def build_release(self):
        rel = HOME / "release"
        for d in SHIPPED:
            shutil.copytree(ROOT / d, rel / d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "state", ".pytest_cache", "dataset", "*.csv.gz"))
        for p in (rel, *rel.rglob("*")):
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        key = load_keys("release")[0]
        m = {"image_digest": image_digest(rel), "built_by": "lab-builder", "files": len([p for p in rel.rglob("*") if p.is_file()])}
        (rel / "manifest.json").write_text(json.dumps({"manifest": m, "sig": key.sign("release", canonical(m))}))
        rep = json.loads((ROOT / "vajra_core/training_report.json").read_text())
        e = {"model_sha256": hashlib.sha256((rel / "vajra_core/model_bundle.joblib").read_bytes()).hexdigest(), "version": rep.get("version", "1"), "test_pr_auc": rep["test"]["pr_auc"],
             "dataset_sha256": rep.get("dataset_sha256")}
        (rel / "registry.json").write_text(json.dumps({"entry": e, "sig": key.sign("model-registry", canonical(e))}))

    def manifest(self):
        return json.loads((HOME / "release/manifest.json").read_text())["manifest"]

    @staticmethod
    def signed_policy(p):
        return {"policy": p, "signature": load_keys("policy-author")[0].sign("policy", canonical(p))}

    def network(self):
        sh("ip", "netns", "add", ROUTER)
        r = ("ip", "-n", ROUTER)
        sh(*r, "link", "set", "lo", "up")
        sh(*r, "addr", "add", f"{CTL}/32", "dev", "lo")
        # Containers mount /proc/sys read-only. This shell has its own mount namespace, so a fresh /proc here affects nothing else.
        sh("ip", "netns", "exec", ROUTER, "sh", "-c", "f=/proc/sys/net/ipv4/ip_forward; [ $(cat $f) = 1 ] || { echo 1 > $f; } 2>/dev/null || { mount -t proc proc /proc && echo 1 > $f; }")
        for i, (z, ip) in enumerate(ZONES.items()):
            gw, n = ip.rsplit(".", 1)[0] + ".1", ns(z)
            sh("ip", "netns", "add", n)
            sh(*r, "link", "add", f"r{i}", "type", "veth", "peer", "name", "eth0", "netns", n)
            sh(*r, "addr", "add", f"{gw}/30", "dev", f"r{i}")
            sh(*r, "link", "set", f"r{i}", "up")
            for a in (("addr", "add", f"{ip}/30", "dev", "eth0"), ("link", "set", "lo", "up"), ("link", "set", "eth0", "up"), ("route", "add", "default", "via", gw)):
                sh("ip", "-n", n, *a)
        c = lambda z: z.replace("-", "_")
        rules = ["table inet vajra {", " set quarantined { type ipv4_addr; }", " set cut { type ipv4_addr . ipv4_addr; }", " counter quarantine_out {}", " counter quarantine_in {}", " counter fault_cut {}",
                 *(f" counter deny_{c(z)} {{}}" for z in ZONES), " counter deny_to_controller {}",
                 " chain forward { type filter hook forward priority 0; policy drop;",
                 "  ip saddr @quarantined counter name quarantine_out drop", "  ip daddr @quarantined counter name quarantine_in drop", "  ip saddr . ip daddr @cut counter name fault_cut drop",
                 "  ct state established,related accept",
                 *(f"  ip saddr {ZONES[a]} ip daddr {ZONES[b]} tcp dport {NET[b][1]} ct state new accept" for a, b in FLOWS),
                 *(f"  ip saddr {ip} counter name deny_{c(z)} drop" for z, ip in ZONES.items()), " }",
                 " chain input { type filter hook input priority 0; policy drop;", "  iif lo accept",
                 "  ct state established ct direction reply accept", "  ip saddr @quarantined counter name quarantine_out drop", "  ip saddr . ip daddr @cut counter name fault_cut drop", "  ct state established accept",
                 *(f"  ip saddr {ZONES[z]} ip daddr {CTL} tcp dport 8000 ct state new accept" for z in TO_CONTROLLER), "  counter name deny_to_controller drop", " }", "}"]
        sh("ip", "netns", "exec", ROUTER, "nft", "-f", "-", input="\n".join(rules))

    # -------------------------------------------------------------- processes
    def pids(self):
        return json.loads(self.pids_file.read_text()) if self.pids_file.exists() else {}

    def start(self, name, release: Path | None = None, **env):
        uid, st = str(UID[name]), HOME / "state" / name
        st.mkdir(parents=True, exist_ok=True)
        os.chown(st, int(uid), int(uid))
        os.chmod(st, 0o750 if name == "ledger" else 0o700)
        caps = "-all,+net_admin" if name == "controller" else "-all"
        cmd = ["ip", "netns", "exec", ns(name), "prlimit", f"--as={MEMORY}", "--nofile=1024", "--core=0", "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "--no-new-privs", f"--inh-caps={caps}",
               *(["--ambient-caps=-all,+net_admin"] if name == "controller" else []), f"--bounding-set={caps}", sys.executable, "-P", "-m", "sentinel.pay" if name in PAY_NODES else f"sentinel.{name}", *([name] if name in PAY_NODES else [])]
        e = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "VAJRA_HOME": str(HOME), "PYTHONPATH": str(release or HOME / "release"), "PYTHONDONTWRITEBYTECODE": "1", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1",
             "HOME": "/nonexistent", "LANG": "C.UTF-8", **env}
        with open(HOME / "logs" / f"{name}.log", "ab") as out:
            p = subprocess.Popen(cmd, env=e, cwd="/", stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True)
        self.pids_file.write_text(json.dumps({**self.pids(), name: p.pid}))
        threading.Thread(target=p.wait, daemon=True).start()

    def send(self, name, sig):
        with contextlib.suppress(ProcessLookupError, KeyError):
            os.kill(self.pids()[name], sig)

    def running(self, name):
        try:
            return "sentinel" in Path(f"/proc/{self.pids()[name]}/cmdline").read_text()
        except (OSError, KeyError):
            return False

    def stop(self, name, sig=signal.SIGTERM):
        if self.running(name):
            self.send(name, signal.SIGCONT)
            self.send(name, sig)
            try:
                self.until(lambda: not self.running(name), 4, "stop")
            except LabError:
                self.send(name, signal.SIGKILL)
                self.until(lambda: not self.running(name), 4, f"{name} to stop")

    def restart(self, name, **env):
        self.stop(name)
        self.start(name, **env)
        self.wait(name)

    def wait(self, name, timeout=40):
        self.until(lambda: self.health(name) in ("ok", "degraded"), timeout, f"{name} to start (see {HOME}/logs/{name}.log)")

    def health(self, name, zone=None):
        import http.client
        c = http.client.HTTPConnection(*NET[name], timeout=1)
        try:
            c.sock = connect_from(zone or name)(NET[name], 1)
            c.request("GET", "/health")
            return json.loads(c.getresponse().read())["status"]
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            return "down"
        finally:
            c.close()

    @staticmethod
    def until(f, timeout, what):
        end = time.time() + timeout
        while time.time() < end:
            if v := f():
                return v
            time.sleep(0.05)
        raise LabError(f"timed out waiting for {what}")

    def down(self):
        for n in self.pids():
            self.stop(n)
        for l in sh("ip", "netns", "list").stdout.splitlines():
            if (n := l.split()[0]).startswith("vj-"):
                sh("ip", "netns", "del", n, check=False)
        self.pids_file.unlink(missing_ok=True)

    def require(self):
        if not all(self.running(n) for n in NET):
            raise LabError("the lab is not running. Start it with: vajra up")

    # -------------------------------------------------------------- clients
    def client(self, to, zone="client", identity=None, fresh=False, key=None) -> SecureClient:
        k = (to, zone, identity)
        if fresh or key or k not in self._clients:
            c = SecureClient(*NET[to], to, self.trust, (identity, key or load_keys(identity)[0]) if identity else None, connect=connect_from(zone))
            if fresh or key:
                return c
            self._clients[k] = c
        return self._clients[k]

    def api(self, to, method, path, body=None, token=None, zone=None, headers=None):
        """-> (status, data). Being refused by the channel counts as its status; being unreachable is 0."""
        zone = zone or ("admin" if to in ("controller",) else "client")
        h = {**(headers or {}), **({"authorization": f"Bearer {token}"} if token else {})}
        try:
            return self.client(to, zone).call(method, path, body, headers=h)
        except Refused as e:
            return e.status, {"detail": e.detail}
        except ChannelError as e:
            return 0, {"detail": str(e)}

    def deployer(self, to, method, path, body=None):
        return self.client(to, "admin", "deployer").ok(method, path, body)

    def status(self):
        return self.deployer("controller", "GET", "/v1/status")

    def policy(self) -> dict:
        db = sqlite3.connect(f"file:{HOME}/state/controller/controller.db?mode=ro", uri=True, timeout=3)
        try:
            return json.loads(db.execute("SELECT body FROM policies ORDER BY version DESC LIMIT 1").fetchone()[0])
        finally:
            db.close()

    def add_tenant(self, name, **limits):
        """Puts another payment app behind the layer: a new signed policy version and an investigator for it."""
        p = self.policy()
        if name in p["tenants"]:
            raise LabError(f"{name} already exists")
        new = {**p, "version": p["version"] + 1, "tenants": {**p["tenants"], name: {**TENANT, **limits}}}
        st, r = self.api("controller", "POST", "/v1/policy", self.signed_policy(new), self.login("admin-1", fresh=True))
        if st != 200:
            raise LabError(str(r["detail"]))
        self.user(f"inv-{name}", name, "investigator")
        return r["version"]

    # -------------------------------------------------------------- people and money
    def users(self):
        f = HOME / "demo-users.json"
        return json.loads(f.read_text()) if f.exists() else {}

    def user(self, uid, tenant="bank", role="user", btc=None, inr=None, history=False, cases=None, password=None):
        pw = password or secrets.token_urlsafe(12)
        self.deployer("controller", "POST", "/v1/users", {"id": uid, "tenant": tenant, "role": role, "password": pw, "cases": cases})
        for a, v in (("BTC", btc), ("INR", inr)):
            if v is not None:
                self.deployer("ledger", "POST", "/v1/seed", {"owner": uid, "asset": a, "amount_minor": v})
        if history:
            self.deployer("risk", "POST", "/v1/seed", {"sender_id": uid, "device_id": f"D-{uid}"})
        f = HOME / "demo-users.json"
        f.write_text(json.dumps({**self.users(), uid: {"password": pw, "tenant": tenant, "role": role}}))
        os.chmod(f, 0o600)
        return uid

    def login(self, uid, fresh=False):
        if fresh or uid not in self.tokens or self.tokens[uid][1] < time.time():
            u = self.users()[uid]
            st, d = self.api("controller", "POST", "/v1/login", {"user": uid, "password": u["password"]})
            if st != 200:
                raise LabError(f"{uid} could not sign in: {d['detail']}")
            self.tokens[uid] = (d["token"], time.time() + 600, d["session"])
        return self.tokens[uid][0]

    def pay(self, uid, asset, amount, to, node="pay-b", device=None, key=None, token=None, **more):
        body = {"asset": asset, "amount_minor": amount, "recipient_id": to, "device_id": device or f"D-{uid}", "idempotency_key": key or "K-" + secrets.token_hex(6), **more}
        return self.api(node, "POST", "/v1/payments", body, token or self.login(uid))

    # -------------------------------------------------------------- independent observation: never through the service under test
    def ledger_db(self, sql, *a):
        """Reads the ledger's file directly, read-only, without asking the ledger."""
        db = sqlite3.connect(f"file:{HOME}/state/ledger/ledger.db?mode=ro", uri=True, timeout=3)
        try:
            return db.execute(sql, a).fetchall()
        finally:
            db.close()

    def balance(self, uid, asset="INR"):
        r = self.ledger_db("SELECT balance FROM accounts WHERE owner=? AND asset=?", uid, asset)
        return r[0][0] if r else 0

    def entries(self, tx=None):
        return self.ledger_db("SELECT count(*) FROM journal WHERE tx_id=?", tx)[0][0] if tx else self.ledger_db("SELECT count(*) FROM journal")[0][0]

    def reach(self, frm, to, port=None, timeout=0.7):
        """Does a TCP connection from one zone to another open?"""
        ip = CTL if to == "controller" else ZONES[to]
        try:
            connect_from(frm)((ip, port or NET[to][1]), timeout).close()
            return True
        except OSError:
            return False

    def counters(self) -> dict:
        t = sh("ip", "netns", "exec", ROUTER, "nft", "-j", "list", "counters", "table", "inet", "vajra").stdout
        return {c["counter"]["name"]: c["counter"]["packets"] for c in json.loads(t)["nftables"] if "counter" in c}

    def ruleset(self):
        return sh("ip", "netns", "exec", ROUTER, "nft", "-s", "list", "table", "inet", "vajra").stdout

    @property
    def observer(self):
        if not self._observer:
            lab = self

            class Observer(Service):
                def client(self, to):
                    return lab.client(to, "admin", "observer")
            self._observer = Observer("observer")
            self._observer.events.start()
        return self._observer

    def probe(self, paths, incident_id=None) -> list[dict]:
        """paths: (from, to, port or None, should it be reachable). The result is recorded as evidence by the observer."""
        with ThreadPoolExecutor(16) as ex:
            got = list(ex.map(lambda x: self.reach(*x[:3]), paths))
        out = [{"from": f, "to": t if not p else f"{t}:{p}", "reached": g, "expected": want} for (f, t, p, want), g in zip(paths, got)]
        self.observer.emit("probe_result", {"probes": out, "counters": self.counters()}, incident_id=incident_id)
        return out

    def events(self, kind=None, after=0, **match) -> list[dict]:
        out = []
        while True:
            r = self.client("vault", "admin", "observer").ok("GET", f"/v1/tail?after={after}&limit=500")
            out += r["items"]
            if not r["items"] or r["items"][-1]["n"] >= r["last"]:
                return [e for e in out if (not kind or e["kind"] == kind) and all(e.get(k) == v for k, v in match.items())]
            after = r["items"][-1]["n"]

    def last_event(self):
        return self.client("vault", "admin", "observer").ok("GET", "/v1/tail?after=0&limit=1")["last"]

    def flush(self, timeout=10, only=None):
        """Waits until every running service has handed its events to the vault. A quarantined node cannot, and is not waited for."""
        cut_off = {n for n in PAY_NODES if NET[n][0] in self.ruleset().split("set cut", 1)[0]}

        def left():
            for n in set(only or (*NET, "observer")) - cut_off:
                f = HOME / "state" / n / "outbox.db"
                if f.exists() and (n == "observer" or self.running(n)):
                    db = sqlite3.connect(f"file:{f}?mode=ro", uri=True, timeout=2)
                    try:
                        if db.execute("SELECT count(*) FROM outbox WHERE sent=0").fetchone()[0]:
                            return False
                    except sqlite3.Error:
                        return False
                    finally:
                        db.close()
            return True
        self.until(left, timeout, "evidence to reach the vault")

    # -------------------------------------------------------------- controlled faults
    @contextlib.contextmanager
    def clock(self, ahead):
        """Moves the lab's trusted clock forward, then back."""
        (HOME / "clock").write_text(str(ahead))
        try:
            yield
            with contextlib.suppress(LabError):
                self.flush(4)
        finally:
            (HOME / "clock").write_text("0")

    @contextlib.contextmanager
    def cut(self, a, b):
        """Drops all traffic between two zones."""
        ip = lambda z: CTL if z == "controller" else ZONES[z]
        pairs = f"{{ {ip(a)} . {ip(b)}, {ip(b)} . {ip(a)} }}"
        nft = ("ip", "netns", "exec", ROUTER, "nft")
        sh(*nft, "add", "element", "inet", "vajra", "cut", pairs)
        try:
            yield
        finally:
            sh(*nft, "delete", "element", "inet", "vajra", "cut", pairs)

    @contextlib.contextmanager
    def paused(self, name):
        """The process is frozen, as if it had hung."""
        self.send(name, signal.SIGSTOP)
        try:
            yield
        finally:
            self.send(name, signal.SIGCONT)

    @contextlib.contextmanager
    def replaced(self, name, **env):
        """Runs a service with different start settings, then puts the normal one back."""
        self.restart(name, **env)
        try:
            yield
        finally:
            self.restart(name)

    def rebuild(self, node, tampered=False):
        """A clean node: new process, new state, new key. The old state is kept aside as evidence first."""
        inc = next(w["incident"] for w in self.status()["workloads"] if w["name"] == node)
        self.stop(node)
        keep = HOME / "snapshots" / f"{inc}-{node}-{int(time.time() * 1000)}"
        shutil.move(HOME / "state" / node, keep)
        db = sqlite3.connect(keep / "outbox.db")
        unsent = db.execute("SELECT count(*) FROM outbox WHERE sent=0").fetchone()[0]
        db.close()
        digest = hashlib.sha256(b"".join(hashlib.sha256(p.read_bytes()).digest() for p in sorted(keep.rglob("*")) if p.is_file())).hexdigest()
        self.observer.emit("snapshot_kept", {"target": node, "files": len([p for p in keep.rglob("*") if p.is_file()]), "content_sha256": digest, "records_never_sent": unsent}, incident_id=inc)
        self.new_keys(node)
        rel = HOME / "release"
        if tampered:
            rel = HOME / "release-tampered"
            shutil.rmtree(rel, ignore_errors=True)
            shutil.copytree(HOME / "release", rel)
            with open(rel / "sentinel/pay.py", "a") as f:
                f.write("\n# one unapproved line\n")
        self.start(node, release=rel)
        self.until(lambda: self.health(node) == "ok", 40, f"{node} to start")
        self.deployer("controller", "POST", "/v1/enroll", {"name": node, "kid": self.kid(node), "image_digest": image_digest(rel)})

    def heal(self):
        """Puts the lab back to normal after a case, whatever the case did."""
        (HOME / "clock").write_text("0")
        sh("ip", "netns", "exec", ROUTER, "nft", "flush", "set", "inet", "vajra", "cut", check=False)
        for n in NET:
            self.send(n, signal.SIGCONT)
            if not self.running(n):
                self.start(n)
                self.wait(n)
        self.until(lambda: self.status()["monitor_ok"], 15, "the monitoring heartbeat")
        for w in self.status()["workloads"]:
            if w["status"] == "QUARANTINED":
                self.rebuild(w["name"])
                self.release(w["name"])

    def release(self, node):
        out = None
        for a in ("admin-1", "admin-2"):
            out = self.api("controller", "POST", "/v1/release", {"target": node}, self.login(a, fresh=True))
            if out[0] != 200:
                raise LabError(f"release refused: {out[1]['detail']}")
        self.until(lambda: self.status()["health"].get(node) == "ok", 10, f"the monitor to see {node} healthy")
        return out[1]
