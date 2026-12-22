"""Network, identity, authorisation, web and API attacks."""
import json
import subprocess
import threading
import time
from html.parser import HTMLParser

from ..channel import ChannelError, Refused, SecureClient
from ..common import NET
from ..lab import FLOWS, TO_CONTROLLER, ZONES, connect_from, ns, sh
from ..pqc import SigningKey, b64
from ..render import case_html, plain
from . import T, case

SERVICES = tuple(NET)


@case("NET-01")
def unauthorised_connection(t: T):
    a = t.lab.counters()["deny_untrusted"]
    p = t.lab.probe([("untrusted", s, None, False) for s in SERVICES] + [("client", "ledger", None, False), ("client", "risk", None, False), ("client", "controller", None, False)])
    t.check("an outsider cannot open a connection to any service, and a customer cannot reach the ledger", not any(x["reached"] for x in p), f"{len(p)} paths tried, {sum(x['reached'] for x in p)} opened")
    n = t.lab.counters()["deny_untrusted"] - a
    t.check("the kernel firewall counted the refused packets", n > 0, f"{n} packets dropped")
    t.recorded("probe_result")
    t.works()


@case("NET-02")
def port_exposure(t: T):
    def listeners():
        out = set()
        for s in SERVICES:
            for l in sh("ip", "netns", "exec", ns(s), "ss", "-ltnH").stdout.splitlines():
                out.add((s, int(l.split()[3].rsplit(":", 1)[1])))
        return out
    want = {(s, NET[s][1]) for s in SERVICES}
    t.check("only the approved listeners exist", listeners() == want, sorted(listeners()))
    paths = [(a, b, None, (a, b) in FLOWS or (b == "controller" and a in TO_CONTROLLER)) for a in ZONES for b in SERVICES if a != b]
    p = t.lab.probe(paths)
    bad = [x for x in p if x["reached"] != x["expected"]]
    t.check("every path between zones matches the approved network policy", not bad, f"{len(p)} paths, {sum(x['reached'] for x in p)} open as approved; mismatches: {bad}")
    rogue = subprocess.Popen(["ip", "netns", "exec", ns("pay-a"), "python3", "-c", "import socket,time;s=socket.create_server(('0.0.0.0',9999));time.sleep(20)"])
    try:
        t.lab.until(lambda: ("pay-a", 9999) in listeners(), 5, "the rogue listener")
        t.check("an unexpected listener is found by the inventory check", listeners() - want == {("pay-a", 9999)}, listeners() - want)
        t.check("the firewall keeps it unreachable", not t.lab.reach("client", "pay-a", 9999))
    finally:
        rogue.kill()
        rogue.wait()
    t.recorded("probe_result")


@case("NET-03")
def bounded_flood(t: T):
    noisy, calm = t.user(), t.user()
    tok, got = t.lab.login(noisy), []
    t.lab.login(calm)

    def hammer():
        c = SecureClient(*NET["pay-b"], "pay-b", t.lab.trust, connect=connect_from("client"))
        for _ in range(40):
            try:
                got.append(c.call("GET", "/v1/balance", headers={"authorization": f"Bearer {tok}"})[0])
            except (ChannelError, Refused):
                got.append(0)
    ts = [threading.Thread(target=hammer) for _ in range(8)]
    t0 = time.time()
    [x.start() for x in ts]
    time.sleep(0.5)
    s = time.time()
    t.works(calm, what="another customer can pay during the flood")
    t.timings["payment_during_flood"] = round((time.time() - s) * 1000)
    [x.join() for x in ts]
    t.check("requests over the limit were refused", got.count(429) > 0, f"{len(got)} requests in {time.time() - t0:.1f} s: {got.count(200)} served, {got.count(429)} refused, {got.count(0)} dropped")
    t.recorded("rate_limited")
    t.check("every service is still healthy", all(t.lab.health(s) == "ok" for s in SERVICES))


@case("NET-04")
def untrusted_peer(t: T):
    n = t.lab.entries()
    for who, note in (("pay-a", "claims to be pay-a"), ("pay-z", "is unknown")):
        c = t.lab.client("ledger", "pay-a", who, key=SigningKey())
        try:
            st = c.call("GET", "/v1/tx/T-1")[0]
        except Refused as e:
            st = e.status
        t.check(f"a peer with its own key that {note} is refused during the handshake", st == 401, f"status {st}")
    t.check("nothing reached the ledger's journal", t.lab.entries() == n)
    t.recorded("channel_refused", source="ledger")
    t.works()


@case("NET-05")
def partition(t: T):
    uid = t.user()
    with t.lab.cut("pay-b", "risk"):
        st, r = t.pay(uid, key="K-part-1")
        t.check("with the decision service cut off, the payment stays pending", st == 200 and r["state"] == "PENDING", r)
        t.unmoved(uid)
        with t.lab.clock(40):
            r2 = t.lab.api("pay-b", "GET", f"/v1/payments/{r['tx_id']}", token=t.lab.login(uid))[1]
            t.check("after its deadline it expires", r2["state"] == "EXPIRED", r2["note"])
    st, r3 = t.pay(uid, key="K-part-1")
    t.check("when the link returns, the old payment is not committed by itself", r3["state"] == "EXPIRED" and r3["tx_id"] == r["tx_id"], r3["state"])
    t.unmoved(uid)
    t.recorded("payment_state", tx_id=r["tx_id"], where=lambda d: d["to"] == "EXPIRED")
    t.works()


@case("AUTH-01")
def wrong_password(t: T):
    a, b = t.user(), t.user()
    got = [t.lab.api("pay-b", "POST", "/v1/login", {"user": a, "password": f"wrong-{i}"}) for i in range(7)]
    t.check("wrong passwords are refused, then the account is throttled", [g[0] for g in got] == [401] * 5 + [429] * 2, [g[0] for g in got])
    ghost = t.lab.api("pay-b", "POST", "/v1/login", {"user": "U-nobody-1", "password": "x"})
    t.check("an unknown user gets exactly the same answer", ghost == got[0], ghost)
    st, _ = t.lab.api("pay-b", "POST", "/v1/login", {"user": b, "password": t.lab.users()[b]["password"]})
    t.check("another user can still sign in", st == 200, st)
    t.recorded("auth_throttled")


@case("AUTH-02")
def revoked_token(t: T):
    uid = t.user()
    tok, sid = t.lab.login(uid), t.lab.tokens[uid][2]
    st, r = t.pay(uid)
    t.check("the session works before it is revoked", r["state"] == "COMMITTED")
    st, _ = t.lab.api("controller", "POST", "/v1/sessions/revoke", {"target": sid, "reason": "lab revocation"}, t.lab.login("admin-1"))
    t.check("an administrator revokes it", st == 200)
    got = {"pay-a": t.lab.pay(uid, "INR", 50_000, "P-001", node="pay-a", token=tok)[0], "pay-b": t.lab.pay(uid, "INR", 50_000, "P-001", token=tok)[0],
           "case": t.lab.api("vault", "GET", f"/v1/cases/CASE-{r['tx_id']}", token=tok)[0], "balance": t.lab.api("pay-b", "GET", "/v1/balance", token=tok)[0]}
    t.check("every service refuses it at once", set(got.values()) == {401}, got)
    t.unmoved(uid, inr=950_000)
    t.recorded("session_revoked")
    t.recorded("access_denied", where=lambda d: "revoked" in d["why"])


@case("AUTH-03")
def expired_session(t: T):
    uid = t.user()
    tok = t.lab.login(uid)
    with t.lab.clock(901):
        st, r = t.lab.pay(uid, "INR", 50_000, "P-001", token=tok)
        t.check("a session older than 15 minutes is refused", st == 401, r)
        t.recorded("access_denied", where=lambda d: "expired" in d["why"])
    t.unmoved(uid)
    t.works(uid, what="with the clock back, the same customer can pay")


@case("AUTH-04")
def compromised_session(t: T):
    a, b = t.user(), t.user()
    ta = t.lab.login(a)
    t.lab.login(b)
    t0 = time.time()
    t.lab.deployer("controller", "POST", "/v1/signal", {"type": "session_compromised", "target": t.lab.tokens[a][2], "detail": "lab signal"})
    st, _ = t.lab.pay(a, "INR", 50_000, "P-001", token=ta)
    t.timings["signal_to_denial"] = round((time.time() - t0) * 1000)
    t.check("the flagged session is refused", st == 401, f"status {st} after {t.timings['signal_to_denial']} ms")
    t.unmoved(a)
    t.works(b, what="other customers are not affected")
    t.lab.login(a, fresh=True)
    t.works(a, what="the same customer can sign in again and pay")
    t.recorded("session_revoked")


@case("AUTH-05")
def impersonation(t: T):
    a, b = t.user(), t.user()
    st, r = t.lab.pay(a, "INR", 50_000, "P-001", sender_id=b)
    t.check("a sender named by the client is refused", st == 422, r)
    ua, intent, dec, tok = t.ready_decision()
    from features import request_digest
    forged = {**intent, "sender_id": b, "tx_id": f"TX-FORGED-{t.after}"}
    forged["request_digest"] = request_digest(forged)
    st, r = t.intruder()("risk", "POST", "/v1/evaluate", {"intent": forged}, tok)
    t.check("even a hijacked Pay node cannot ask for a payment from someone else's account", st == 403, r)
    t.unmoved(b)
    t.recorded("access_denied", where=lambda d: d.get("claimed_sender") == b)


# ------------------------------------------------------------------ authorisation
def _control_state(t):
    s = t.lab.status()
    return json.dumps([s["workloads"], s["policy"]], sort_keys=True), t.lab.ruleset()


@case("AZ-01")
def escalation(t: T):
    uid, before = t.user(), _control_state(t)
    t.check("a customer's network cannot even reach the controller", not t.lab.reach("client", "controller"))
    got = {p: t.lab.api("controller", "POST", p, {"target": "pay-b", "reason": "x"}, t.lab.login(uid))[0] for p in ("/v1/quarantine", "/v1/release", "/v1/users/disable", "/v1/sessions/revoke")}
    t.check("from inside the management network, a customer's session is still refused", set(got.values()) == {403}, got)
    t.check("nothing in the control plane changed", _control_state(t) == before)
    t.recorded("access_denied", source="controller")


@case("AZ-02")
def cross_account(t: T):
    a, b = t.user(), t.user()
    rb, ra = t.pay(b)[1], t.pay(a)[1]
    t.lab.flush()
    st1, r1 = t.lab.api("pay-b", "GET", f"/v1/payments/{rb['tx_id']}", token=t.lab.login(a))
    st2, r2 = t.lab.api("vault", "GET", f"/v1/cases/CASE-{rb['tx_id']}", token=t.lab.login(a))
    g1, g2 = t.lab.api("pay-b", "GET", "/v1/payments/TX-NONE0", token=t.lab.login(a)), t.lab.api("vault", "GET", "/v1/cases/CASE-TX-NONE0", token=t.lab.login(a))
    t.check("A cannot read B's payment or evidence", (st1, st2) == (404, 404), (st1, st2))
    t.check("the answer does not even reveal that they exist", ((st1, r1), (st2, r2)) == (g1, g2) and b not in json.dumps([r1, r2]), (r1, r2))
    t.check("A can still read their own", t.lab.api("pay-b", "GET", f"/v1/payments/{ra['tx_id']}", token=t.lab.login(a))[0] == 200 and t.lab.api("vault", "GET", f"/v1/cases/CASE-{ra['tx_id']}", token=t.lab.login(a))[0] == 200)
    t.recorded("access_denied", where=lambda d: d.get("user") == a)


@case("AZ-03")
def unauthorised_admin(t: T):
    before = _control_state(t)
    for who in (t.user(), "inv-1"):
        got = [t.lab.api("controller", "POST", p, {"target": "pay-a"}, t.lab.login(who))[0] for p in ("/v1/quarantine", "/v1/release")]
        t.check(f"{'a customer' if who.startswith('U-') else 'an investigator'} cannot quarantine or release a node", got == [403, 403], got)
    t.check("isolation state and firewall rules are unchanged", _control_state(t) == before)
    t.recorded("access_denied", source="controller", where=lambda d: "release" in d["what"])


@case("AZ-04")
def role_field(t: T):
    uid = t.user()
    st, r = t.lab.pay(uid, "INR", 50_000, "P-001", role="admin")
    t.check("a role field in a payment is refused", st == 422, r)
    st, r = t.lab.api("pay-b", "POST", "/v1/login", {"user": uid, "password": t.lab.users()[uid]["password"], "role": "admin"})
    t.check("a role field at sign-in is refused", st == 422, r)
    st, _ = t.lab.api("controller", "POST", "/v1/quarantine", {"target": "pay-a"}, t.lab.login(uid))
    t.check("the stored role still decides", st == 403, st)
    t.unmoved(uid)
    t.recorded("request_rejected")


@case("AZ-05")
def policy_change(t: T):
    before, now = t.lab.status()["policy"], t.lab.policy()
    loose = {**now, "version": now["version"] + 1, "tenants": {k: {**p, "inr_ceiling_minor": 10 ** 11} for k, p in now["tenants"].items()}}
    st, r = t.lab.api("controller", "POST", "/v1/policy", t.lab.signed_policy(loose), t.lab.login(t.user()))
    t.check("a customer cannot install a policy, even a correctly signed one", st == 403, r)
    bad = {"policy": loose, "signature": SigningKey().sign("policy", b"x")}
    st, r = t.lab.api("controller", "POST", "/v1/policy", bad, t.lab.login("admin-1"))
    t.check("an administrator cannot install a policy that the policy author did not sign", st == 403, r)
    t.check("the active policy version and digest are unchanged", t.lab.status()["policy"] == before, before)
    t.recorded("policy_rejected")


# ------------------------------------------------------------------ web
class _Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs, self.text = [], [], ""

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += [a for a, _ in attrs]

    def handle_data(self, d):
        self.text += d


@case("WEB-01")
def markup(t: T):
    uid, evil = t.user(), "<script>alert('x')</script><img src=x onerror=1>\x1b[2J\x1b]0;owned\x07"
    st, r = t.lab.pay(uid, "INR", 50_000, "<b>P-001</b>")
    t.check("markup in an ID field is refused", st == 422)
    st, r = t.pay(uid, memo=evil)
    t.check("free text is stored as plain data", st == 200 and r["memo"] == evil)
    t.lab.flush()
    c = t.lab.api("vault", "GET", f"/v1/cases/CASE-{r['tx_id']}", token=t.lab.login("inv-1"))[1]
    c["evidence"][0]["data"] = {"memo": evil}
    c["timeline"][0]["text"] = evil
    p = _Tags()
    p.feed(case_html(c))
    t.check("in the HTML report it is text, not markup", not {"script", "img"} & set(p.tags) and not [a for a in p.attrs if a.startswith("on")] and "alert('x')" in p.text, sorted(set(p.tags)))
    t.check("in the terminal its control codes are shown, not obeyed", "\x1b" not in plain(evil) and "\\x1b" in plain(evil), plain(evil)[-24:])


@case("WEB-02")
def csrf(t: T):
    uid, n = t.user(), t.lab.entries()
    tok = t.lab.login(uid)
    n = t.lab.entries()
    body = {"asset": "INR", "amount_minor": 50_000, "recipient_id": "P-001", "device_id": "D-1", "idempotency_key": "K-csrf"}
    st, r = t.lab.api("pay-b", "POST", "/v1/payments", body, headers={"origin": "https://evil.test", "cookie": f"session={tok}"})
    t.check("a request from another site, carrying the victim's cookie, is refused", st == 403, r)
    st, r = t.lab.api("pay-b", "POST", "/v1/payments", body, headers={"cookie": f"session={tok}"})
    t.check("a cookie alone never signs anyone in: only an explicit bearer token does", st == 401, r)
    t.check("no payment was made", t.lab.entries() == n)
    t.unmoved(uid)
    t.recorded("cross_origin_refused")


@case("WEB-03")
def redirect(t: T):
    uid = t.user()
    bad = ["https://evil.test/", "http://pay.example.test/", "https://pay.example.test@evil.test/", "https://pay.example.test.evil.test/", "//evil.test", "javascript:alert(1)", "https://evil.test\\@pay.example.test/"]
    got = [t.lab.pay(uid, "INR", 50_000, "P-001", return_url=u)[0] for u in bad]
    t.check("every return address outside the allowed list is refused", set(got) == {422}, dict(zip(bad, got)))
    t.unmoved(uid)
    st, r = t.pay(uid, return_url="https://pay.example.test/done")
    t.check("the approved address works, and holds no session token", r["state"] == "COMMITTED" and r["return_url"] == "https://pay.example.test/done")
    t.recorded("redirect_refused")


@case("WEB-04")
def client_side(t: T):
    uid = t.user()
    for f in ({"balance": 10 ** 9}, {"risk_score": 0}, {"decision": "ALLOW"}):
        st, _ = t.lab.pay(uid, "INR", 700_000, "P-777", **f)
        t.check(f"a client-supplied {next(iter(f))} is refused", st == 422, st)
    st, r = t.pay(uid, amount=700_000, to="P-777")
    t.check("the server's own decision applies", r["state"] in ("HELD", "DENIED"), r["note"])
    t.unmoved(uid)
    t.recorded("request_rejected")


@case("WEB-05")
def upload(t: T):
    uid = t.user()
    st, r = t.pay(uid)
    t.lab.flush()
    tok, cid = t.lab.login("inv-1"), f"CASE-{r['tx_id']}"
    up = lambda name, data: t.lab.api("vault", "POST", f"/v1/cases/{cid}/upload", {"filename": name, "content": b64(data)}, tok)[0]
    bad = {"program.exe": b"MZ\x90", "note.txt": b"MZ\x90\x00", "run.txt": b"#!/bin/sh\nid", "photo.png": b"not a png", "../../etc/passwd.txt": b"x", "big.txt": b"a" * 100_001, "page.html": b"<script>", "empty.txt": b""}
    got = {n: up(n, d) for n, d in bad.items()}
    t.check("wrong types, disguised programs, path tricks and oversized files are refused", set(got.values()) == {422}, got)
    t.check("an approved file is accepted", up("statement.txt", b"ordinary note") == 200)
    t.recorded("document", tx_id=r["tx_id"])
    t.recorded("access_denied", where=lambda d: d["what"] == "file upload")


# ------------------------------------------------------------------ API
@case("API-01")
def no_credentials(t: T):
    n = t.lab.entries()
    routes = [("pay-b", "POST", "/v1/payments", {"asset": "INR", "amount_minor": 1, "recipient_id": "P-1", "device_id": "D-1", "idempotency_key": "K-1"}), ("pay-b", "GET", "/v1/payments/TX-1", None), ("pay-b", "GET", "/v1/balance", None),
              ("pay-b", "POST", "/v1/payments/TX-1/approve", None), ("vault", "GET", "/v1/cases", None), ("vault", "GET", "/v1/cases/CASE-1", None), ("vault", "POST", "/v1/cases/CASE-1/ask", {"question": "x"}), ("vault", "GET", "/v1/cases/CASE-1/export", None),
              ("controller", "POST", "/v1/quarantine", {"target": "pay-a"}), ("controller", "POST", "/v1/release", {"target": "pay-a"}), ("controller", "GET", "/v1/status", None), ("controller", "POST", "/v1/sessions/revoke", {"target": "S-1"})]
    got = {f"{s} {p}": t.lab.api(s, m, p, b)[0] for s, m, p, b in routes}
    t.check("every protected route refuses a caller without credentials", set(got.values()) == {401}, got)
    import http.client
    c = http.client.HTTPConnection(*NET["pay-b"], timeout=2)
    c.sock = connect_from("client")(NET["pay-b"], 2)
    c.request("GET", "/v1/balance")
    t.check("a request outside the encrypted channel is refused", c.getresponse().status == 426)
    c.close()
    t.check("nothing was written", t.lab.entries() == n)
    t.recorded("access_denied")


@case("API-02")
def malformed(t: T):
    uid = t.user()
    h = {"authorization": f"Bearer {t.lab.login(uid)}"}
    c = t.lab.client("pay-b", "client")
    bad = [b'{"asset": "INR", ', b"", b"[]", b'"x"', b'{"asset":"INR"}', b"\xff\xfe", b"[" * 5000, b'{"asset":"INR","amount_minor":NaN}']
    got = [c.call("POST", "/v1/payments", raw=x, headers=h) for x in bad]
    t.check("each malformed request gets a plain client error", all(400 <= s < 500 for s, _ in got), [s for s, _ in got])
    t.check("no reply leaks internals", not any(w in json.dumps([d for _, d in got if not isinstance(d, bytes)]) for w in ("Traceback", "File \\", "sqlite", "/var/lib")))
    st, _ = c._http("/pqc/call", b"{not json")
    t.check("a malformed channel message is refused too", st == 400, st)
    t.check("the service is healthy", t.lab.health("pay-b") == "ok")
    t.unmoved(uid)
    t.works(uid)


@case("API-03")
def low_privilege(t: T):
    uid, before, n = t.user(), _control_state(t), t.lab.entries()
    in_a = t.intruder()
    tok = t.lab.login(uid)
    got = {"ledger seed": in_a("ledger", "POST", "/v1/seed", {"owner": uid, "asset": "INR", "amount_minor": 1})[0], "ledger reconcile": in_a("ledger", "POST", "/v1/reconcile")[0],
           "ledger compensate": in_a("ledger", "POST", "/v1/compensate", {"tx_id": "TX-1", "reason": "because"}, tok)[0], "risk seed": in_a("risk", "POST", "/v1/seed", {"sender_id": uid, "device_id": "D-1"})[0],
           "vault tail": in_a("vault", "GET", "/v1/tail")[0], "enrol": in_a("controller", "POST", "/v1/enroll", {"name": "pay-a", "kid": "x", "image_digest": "x"})[0], "signal": in_a("controller", "POST", "/v1/signal", {"type": "node_compromised", "target": "pay-b"})[0]}
    t.check("a Pay node's identity cannot use any privileged service route", set(got.values()) == {403}, got)
    st, _ = t.lab.pay("inv-1", "INR", 100, "P-001", device="D-1")
    t.check("an investigator cannot make payments", st == 403, st)
    t.check("protected state is unchanged", _control_state(t) == before and t.lab.entries() == n)
    t.recorded("access_denied", source="ledger")


@case("API-04")
def oversized(t: T):
    uid = t.user()
    h = {"authorization": f"Bearer {t.lab.login(uid)}"}
    st, r = t.lab.client("pay-b", "client").call("POST", "/v1/payments", raw=b'{"memo":"' + b"a" * 65_600 + b'"}', headers=h)
    t.check("a body slightly over 64 KB is refused before it is parsed", st == 413, r)
    st, _ = t.lab.client("pay-b", "client")._http("/pqc/call", b"a" * 200_000)
    t.check("so is an oversized channel message, before it is decrypted", st in (413,), st)
    t.recorded("channel_refused", where=lambda d: "large" in d["why"])
    t.works(uid)


@case("API-05")
def server_owned(t: T):
    uid, n = t.user(), t.lab.entries()
    n = t.lab.entries()
    for f in ({"status": "COMMITTED"}, {"approvals": ["admin-1", "admin-2"]}, {"receipt": {"seq": 1}}, {"tx_id": "TX-MINE1"}):
        st, _ = t.lab.pay(uid, "INR", 50_000, "P-001", **f)
        t.check(f"a client-supplied {next(iter(f))} is refused", st == 422, st)
    t.check("no journal entry was made", t.lab.entries() == n)
    t.unmoved(uid)
    t.recorded("request_rejected")
