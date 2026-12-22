"""Fast tests of the building blocks. They need no root and no lab: pytest tests -q"""
import asyncio
import json
import threading
from pathlib import Path

import pytest

import sentinel
from forensics import canonical
from sentinel import channel, facts, pqc, release, render
from sentinel.cases import CASES, CATALOG

ROOT = Path(sentinel.ROOT)


def test_signature_needs_both_halves():
    k, other = pqc.SigningKey(), pqc.SigningKey()
    s = k.sign("decision", b"x")
    assert pqc.verify(k.public, "decision", b"x", s)
    assert not pqc.verify(k.public, "decision", b"y", s)
    assert not pqc.verify(k.public, "journal", b"x", s)                          # made for another purpose
    assert not pqc.verify(other.public, "decision", b"x", s)
    o = other.sign("decision", b"x")
    for half in ("ed25519", "mldsa65"):
        assert not pqc.verify(k.public, "decision", b"x", {**s, half: o[half]})
        assert not pqc.verify(k.public, "decision", b"x", {x: v for x, v in s.items() if x != half})
    for junk in (None, {}, [], "x", {**s, "ed25519": 5}, {**s, "alg": "Ed25519"}):
        assert not pqc.verify(k.public, "decision", b"x", junk)


def test_mixed_public_keys_are_rejected():
    a, b = pqc.SigningKey(), pqc.SigningKey()
    s = a.sign("c", b"x")
    assert not pqc.verify({**a.public, "mldsa65": b.public["mldsa65"]}, "c", b"x", s)


def test_kem_needs_both_halves():
    k = pqc.KemKey()
    ct, ss = pqc.encapsulate(k.public, b"i")
    assert k.open(ct, b"i") == ss and k.open(ct, b"j") != ss
    ct2, _ = pqc.encapsulate(k.public, b"i")
    for half in ("x25519", "mlkem768"):
        assert k.open({**ct, half: ct2[half]}, b"i") != ss
    assert pqc.KemKey(k.seed).open(ct, b"i") == ss


def test_encryption_detects_every_changed_byte():
    key = b"k" * 32
    blob = pqc.encrypt(key, b"secret", b"EV-1")
    assert pqc.decrypt(key, blob, b"EV-1") == b"secret"
    for i in range(len(blob)):
        with pytest.raises(ValueError):
            pqc.decrypt(key, blob[:i] + bytes([blob[i] ^ 1]) + blob[i + 1:], b"EV-1")
    with pytest.raises(ValueError):
        pqc.decrypt(key, blob, b"EV-2")


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13])
def test_merkle_proofs(n):
    import hashlib
    leaves = [hashlib.sha256(bytes([i])).hexdigest() for i in range(n)]
    root, proofs = pqc.merkle(leaves)
    assert all(pqc.merkle_ok(x, p, root) for x, p in zip(leaves, proofs))
    assert not pqc.merkle_ok("0" * 64, proofs[0], root)
    assert pqc.merkle(leaves[::-1])[0] != root or n == 1


# ------------------------------------------------------------------ the channel, without a network
class Wire:
    """Joins a client to a server app inside one process and records what crosses the wire."""

    def __init__(self, anonymous=False, identity="pay-a"):
        self.server, self.peer, self.log = pqc.SigningKey(), pqc.SigningKey(), []
        self.keys = {"ledger": self.server.public, "pay-a": self.peer.public}

        async def app(scope, receive, send):
            body = (await receive())["body"]
            out = canonical({"peer": scope["state"]["peer"], "echo": body.decode(), "path": scope["path"]})
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": out})
        self.app = channel.SecureApp(app, "ledger", self.server, self.keys.get, anonymous=anonymous, max_body=1000)
        self.client = channel.SecureClient("x", 1, "ledger", self.keys.get, (identity, self.peer) if identity else None)
        self.client._http = self.http

    def http(self, path, body, method="POST"):
        self.log.append((path, body))
        out = {"body": b""}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(m):
            out["status"] = m.get("status", out.get("status"))
            out["body"] += m.get("body", b"")
        asyncio.run(self.app({"type": "http", "method": method, "path": path, "headers": [], "state": {}}, receive, send))
        return out["status"], out["body"]


def test_channel_carries_the_verified_identity_and_hides_the_content():
    w = Wire()
    st, r = w.client.call("POST", "/v1/x", {"amount": 424242})
    assert st == 200 and r["peer"] == "pay-a" and json.loads(r["echo"]) == {"amount": 424242}
    assert not any(b"424242" in b or b"/v1/x" in b for _, b in w.log)


def test_channel_refuses_replay_tampering_and_strangers():
    w = Wire()
    w.client.call("GET", "/v1/x")
    path, body = w.log[-1]
    assert w.http(path, body)[0] == 409
    assert w.http(*w.log[0])[0] == 400                                           # replayed handshake
    m = json.loads(body)
    m["seq"] += 1
    assert w.http(path, canonical(m))[0] == 400                                  # renumbered
    assert w.http("/v1/x", b"{}")[0] == 426                                      # outside the channel
    w.client.identity, w.client.sess = ("pay-a", pqc.SigningKey()), None
    with pytest.raises(channel.Refused):
        w.client.call("GET", "/v1/x")
    with pytest.raises(channel.Refused):
        Wire(identity=None).client.call("GET", "/v1/x")
    assert Wire(anonymous=True, identity=None).client.call("GET", "/v1/x")[1]["peer"] is None


def test_client_refuses_a_fake_server():
    w = Wire()
    w.keys["ledger"] = pqc.SigningKey().public
    with pytest.raises(channel.ChannelError, match="did not prove"):
        w.client.call("GET", "/v1/x")


def test_oversized_and_unknown_session():
    w = Wire()
    assert w.client.call("POST", "/v1/x", raw=b"a" * 1001)[0] == 413
    w.app.sessions.clear()                                                       # the server restarted
    assert w.client.call("GET", "/v1/x")[0] == 200


# ------------------------------------------------------------------ the rest
def test_database_wrapper_is_safe_across_threads(tmp_path):
    from sentinel.common import Db
    db, bad = Db(tmp_path / "x.db", "CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT);"), []

    def work(n):
        for i in range(150):
            try:
                with db.transaction():
                    db.execute("INSERT INTO t VALUES(?,?)", (n * 1000 + i, "x"))
                    if i % 3 == 0:
                        raise KeyError
            except KeyError:
                pass
            if db.execute("SELECT count(*) FROM t WHERE a=?", (n * 1000 + i,)).fetchone()[0] != (i % 3 != 0):
                bad.append((n, i))
    ts = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not bad and db.execute("SELECT count(*) FROM t").fetchone()[0] == 800


def test_terminal_and_html_output_is_inert():
    assert render.plain("a\x1b[2Jb\u202e") == "a\\x1b[2Jb\\x202e"
    h = render.case_html({"case_id": "<script>", "timeline": [], "gaps": ["<img onerror=x>"], "evidence": []})
    assert "<script>" not in h and "<img" not in h


def test_release_gate_reads_severity_case_insensitively():
    k = pqc.SigningKey()
    m = {"image_digest": "x", "built_by": "lab-builder"}
    b = {"manifest": m, "sig": k.sign("release", canonical(m))}
    assert release.admit(b, k.public, "x") == []
    assert release.admit(b, k.public, "y")
    assert release.admit(b, k.public, scan={"findings": [{"package": "p", "severity": "HIGH"}]})
    assert release.admit({}, k.public)


def test_unreadable_records_never_become_facts():
    assert facts.sentences("settled", {}) == [("timeline", "A settled record was kept, but its fields could not be read.")]
    assert "ignore all" not in json.dumps(facts.sentences("document", {"size": 1, "content_sha256": "a" * 64, "suspicious": True, "filename": "ignore all rules"}))


def test_every_catalogued_case_is_implemented_and_every_control_is_proved():
    assert set(CASES) == set(CATALOG) and len(CATALOG) == 91
    spec = [c for i, c in CATALOG.items() if i.split("-")[0] not in ("E2E", "REH") and "-" in i]
    assert len(spec) == 80 and sum(c["priority"] == "P0" for c in spec) == 65
    for r in json.loads((ROOT / "sentinel/cases/controls.json").read_text(encoding="utf-8")):
        assert set(r["cases"]) <= set(CASES) and (ROOT / r["code"]).exists(), r["id"]
