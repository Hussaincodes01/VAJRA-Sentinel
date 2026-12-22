"""The hybrid post-quantum channel. Every request between services and clients travels inside it.

Handshake: the client sends one-time X25519 and ML-KEM-768 keys, the server answers with its own share; both sides sign what
they saw with Ed25519 + ML-DSA-65. One-time keys mean that a stolen long-term key does not open recorded traffic.
Each request and reply is AES-256-GCM encrypted and numbered, so a replayed or altered message is refused.

This is a lab protocol that has had no outside review. At a real edge use TLS 1.3 with X25519MLKEM768 (RFC 10024).
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import threading
import time

from forensics import canonical, load_strict

from .pqc import KEM_ALG, KemKey, SigningKey, b64, decrypt, encapsulate, encrypt, hkdf, unb64, verify

MAX_AGE, SESSION_LIFE = 60, 900


class ChannelError(Exception):
    """The peer could not be reached or did not prove who it is."""


class Refused(ChannelError):
    def __init__(self, status, detail):
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


# ------------------------------------------------------------------ client
class SecureClient:
    def __init__(self, host, port, server: str, trust, identity: tuple[str, SigningKey] | None = None, timeout=6.0, connect=None):
        self.addr, self.server, self.trust, self.identity, self.timeout = (host, port), server, trust, identity, timeout
        self.connect = connect or (lambda addr, timeout: socket.create_connection(addr, timeout))
        self.lock, self.sess = threading.Lock(), None

    def _http(self, path, body: bytes):
        c = http.client.HTTPConnection(*self.addr, timeout=self.timeout)
        try:
            c.sock = self.connect(self.addr, min(self.timeout, 2.0))
            c.sock.settimeout(self.timeout)
            c.request("POST", path, body, {"content-type": "application/octet-stream"})
            r = c.getresponse()
            return r.status, r.read()
        except (OSError, http.client.HTTPException) as e:
            raise ChannelError(f"{self.server} is unreachable ({type(e).__name__})") from e
        finally:
            c.close()

    def _handshake(self):
        kem = KemKey()
        name, key = self.identity or (None, None)
        hello = {"v": 1, "alg": KEM_ALG, "to": self.server, "from": name, "share": kem.public, "nonce": b64(os.urandom(16)), "at": time.time()}
        msg = {"hello": hello, "sig": key.sign("channel-client", canonical(hello)) if key else None}
        status, body = self._http("/pqc/hello", canonical(msg))
        if status != 200:
            raise Refused(status, _detail(body))
        try:
            r = load_strict(body)
            if not verify(self.trust(self.server), "channel-server", canonical(r["hello"]), r["sig"]):
                raise ChannelError(f"{self.server} did not prove its identity")
            if r["hello"]["client_hello"] != hashlib.sha256(canonical(hello)).hexdigest():
                raise ChannelError("handshake was altered")
            k = kem.open(r["hello"]["share"], b"channel")
            sid = r["hello"]["session"]
        except (KeyError, TypeError, ValueError) as e:
            raise ChannelError(f"bad handshake from {self.server}") from e
        self.sess = {"id": sid, "up": hkdf(k, b"", b"c2s"), "down": hkdf(k, b"", b"s2c"), "seq": 0, "till": time.time() + SESSION_LIFE - 30}

    def call(self, method, path, body=None, headers=None, raw: bytes | None = None):
        """-> (status, parsed JSON or bytes)"""
        inner = {"method": method, "path": path, "headers": {k.lower(): v for k, v in (headers or {}).items()},
                 "body": b64(raw if raw is not None else canonical(body) if body is not None else b"")}
        for attempt in (1, 2):
            with self.lock:
                if not self.sess or time.time() > self.sess["till"]:
                    self._handshake()
                s = self.sess
                s["seq"] += 1
                seq = s["seq"]
            aad = f"{s['id']}|{seq}".encode()
            blob = encrypt(s["up"], canonical(inner), b"c2s|" + aad)
            status, reply = self._http("/pqc/call", canonical({"session": s["id"], "seq": seq, "data": b64(blob)}))
            if status == 440 and attempt == 1:       # the server restarted and forgot the session; nothing was executed
                self.sess = None
                continue
            if status != 200:
                raise Refused(status, _detail(reply))
            try:
                out = load_strict(decrypt(s["down"], unb64(load_strict(reply)["data"]), b"s2c|" + aad))
            except (ValueError, KeyError, TypeError) as e:
                raise ChannelError(f"unreadable reply from {self.server}") from e
            data = unb64(out["body"])
            if "json" in out["type"]:
                data = json.loads(data) if data else None
            return out["status"], data
        raise ChannelError(f"no session with {self.server}")

    def ok(self, method, path, body=None, **kw):
        status, data = self.call(method, path, body, **kw)
        if status >= 400:
            raise Refused(status, data.get("detail", data) if isinstance(data, dict) else data)
        return data


def _detail(body):
    try:
        return json.loads(body)["detail"]
    except (ValueError, KeyError, TypeError):
        return "refused"


# ------------------------------------------------------------------ server
class SecureApp:
    """ASGI wrapper. Only /health is readable in clear; everything else must arrive through the channel."""

    def __init__(self, app, name: str, key: SigningKey, trust, anonymous=False, max_body=65536, on_refused=None):
        self.app, self.name, self.key, self.trust = app, name, key, trust
        self.anonymous, self.max_body, self.on_refused = anonymous, max_body, on_refused or (lambda why, who: None)
        self.sessions, self.nonces, self.lock = {}, {}, threading.Lock()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        if path == "/health" and scope["method"] == "GET":
            return await self.app({**scope, "state": {**scope.get("state", {}), "peer": None}}, receive, send)
        if path not in ("/pqc/hello", "/pqc/call") or scope["method"] != "POST":
            self.on_refused("plaintext request", None)
            return await _reply(send, 426, "use the hybrid post-quantum channel")
        limit = self.max_body * 2 + 8192                       # base64 twice, plus the envelope
        body = b""
        while True:
            m = await receive()
            if m["type"] == "http.disconnect":
                return
            body += m.get("body", b"")
            if len(body) > limit:
                self.on_refused("request too large", None)
                return await _reply(send, 413, "request too large")
            if not m.get("more_body"):
                break
        try:
            msg = load_strict(body)
            if path == "/pqc/hello":
                return await self._hello(msg, send)
            return await self._call(msg, scope, send)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.on_refused("malformed channel message", None)
            return await _reply(send, 400, "malformed channel message")

    async def _hello(self, msg, send):
        h, who = msg["hello"], msg["hello"]["from"]
        now = time.time()
        if h["to"] != self.name or h["v"] != 1 or h["alg"] != KEM_ALG or abs(now - h["at"]) > MAX_AGE:
            self.on_refused("stale or misdirected handshake", who)
            return await _reply(send, 400, "stale or misdirected handshake")
        with self.lock:
            self.nonces = {n: t for n, t in self.nonces.items() if now - t < 2 * MAX_AGE}
            if h["nonce"] in self.nonces:
                self.on_refused("replayed handshake", who)
                return await _reply(send, 400, "replayed handshake")
            self.nonces[h["nonce"]] = now
        kid = None
        if who is not None:
            pub = self.trust(who)
            if not pub or not verify(pub, "channel-client", canonical(h), msg["sig"]):
                self.on_refused("unknown or unproven service identity", str(who)[:64])
                return await _reply(send, 401, "unknown or unproven service identity")
            kid = msg["sig"]["kid"]
        elif not self.anonymous:
            self.on_refused("service identity required", None)
            return await _reply(send, 401, "service identity required")
        share, k = encapsulate(h["share"], b"channel")
        sid = os.urandom(16).hex()
        out = {"session": sid, "share": share, "client_hello": hashlib.sha256(canonical(h)).hexdigest(), "from": self.name}
        with self.lock:
            self.sessions = {i: s for i, s in self.sessions.items() if s["till"] > now}
            self.sessions[sid] = {"up": hkdf(k, b"", b"c2s"), "down": hkdf(k, b"", b"s2c"), "seen": set(), "peer": who, "kid": kid, "till": now + SESSION_LIFE}
        await _reply(send, 200, None, canonical({"hello": out, "sig": self.key.sign("channel-server", canonical(out))}))

    async def _call(self, msg, scope, send):
        s, seq = self.sessions.get(msg["session"]), msg["seq"]
        if not s or s["till"] < time.time():
            return await _reply(send, 440, "session unknown")
        aad = f"{msg['session']}|{seq}".encode()
        inner = load_strict(decrypt(s["up"], unb64(msg["data"]), b"c2s|" + aad))
        with self.lock:                                        # checked after decryption: a forger cannot burn numbers
            if type(seq) is not int or seq in s["seen"]:
                self.on_refused("replayed channel message", s["peer"])
                return await _reply(send, 409, "replayed channel message")
            s["seen"].add(seq)
        data = unb64(inner["body"])
        if len(data) > self.max_body:
            self.on_refused("request too large", s["peer"])
            return await self._seal(s, aad, 413, "application/json", b'{"detail":"request too large"}', send)
        path, _, query = inner["path"].partition("?")
        heads = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in inner["headers"].items()]
        heads += [(b"content-length", str(len(data)).encode()), *([] if any(k == b"content-type" for k, _ in heads) else [(b"content-type", b"application/json")])]
        inner_scope = {**scope, "method": inner["method"], "path": path, "raw_path": path.encode(), "query_string": query.encode(), "headers": heads,
                       "state": {**scope.get("state", {}), "peer": s["peer"], "kid": s["kid"]}}
        sent, out = [False], {"status": 500, "type": "", "body": b""}

        async def recv():
            if sent[0]:
                return {"type": "http.disconnect"}
            sent[0] = True
            return {"type": "http.request", "body": data, "more_body": False}

        async def capture(m):
            if m["type"] == "http.response.start":
                out["status"] = m["status"]
                out["type"] = dict(m["headers"]).get(b"content-type", b"").decode()
            elif m["type"] == "http.response.body":
                out["body"] += m.get("body", b"")
        try:
            await self.app(inner_scope, recv, capture)
        except Exception:                                      # logged by the server; the caller learns nothing about internals
            out = {"status": 500, "type": "application/json", "body": b'{"detail":"internal error"}'}
        await self._seal(s, aad, out["status"], out["type"], out["body"], send)

    async def _seal(self, s, aad, status, ctype, body, send):
        blob = encrypt(s["down"], canonical({"status": status, "type": ctype, "body": b64(body)}), b"s2c|" + aad)
        await _reply(send, 200, None, canonical({"data": b64(blob)}))


async def _reply(send, status, detail, body=None):
    body = body if body is not None else canonical({"detail": detail})
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
