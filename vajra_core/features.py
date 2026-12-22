"""Cleaning, point-in-time features and the entity graph.

Training and the live API both use exactly this code: train_model.py replays the history through EngineState in arrival
order, and vajra_ai_app.py feeds it one request at a time. Each request is measured only against earlier requests.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
from bisect import insort
from collections import deque

import networkx as nx

DIGEST_FIELDS = ("tx_id", "request_id", "asset", "amount_minor", "sender_id", "recipient_id", "device_id", "session_id",
                 "created_at_utc", "expires_at_utc")
IST = 19800
MAX_CLIENT_AHEAD = 18900        # clients run up to 3 h fast; a clock 5 h 15 m or more ahead is IST labelled as UTC
M10, H1, H24 = 600, 3600, 86400

FEATURES = [
    # amount against this sender's own history (same asset)
    "log_amount", "amount_vs_median", "amount_vs_max", "is_btc",
    # velocity
    "tx_10m", "tx_1h", "tx_24h", "amt_10m", "amt_1h", "amt_24h", "secs_since_last",
    # novelty
    "is_new_recipient", "is_new_device", "is_new_session", "recipient_times_paid", "new_recipients_1h", "new_recipients_24h",
    # context
    "hour_dev", "n_prior", "is_cold_start",
    # graph
    "device_other_senders", "recipient_other_senders", "linked_senders", "recipient_age",
    # data-quality anomalies, kept as signals instead of being silently repaired
    "is_missing_device", "is_missing_session", "is_digest_mismatch", "is_expires_before_created", "clock_skew_sec",
    "is_ist_as_utc", "is_bad_amount",
]


# ------------------------------------------------------------------ cleaning
class BadRequest(ValueError):
    """The request cannot be interpreted at all."""


def request_digest(raw: dict) -> str:
    text = {k: "" if raw.get(k) is None else str(raw[k]) for k in DIGEST_FIELDS}
    return hashlib.sha256(json.dumps(text, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def parse_time(value) -> tuple[float, str]:
    """-> (epoch seconds, format). A timestamp without a zone is read as UTC and labelled, so nothing is hidden."""
    s = str(value).strip()
    try:
        if re.fullmatch(r"\d{12,13}", s):
            return int(s) / 1000, "epoch_millis"
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if t.tzinfo is None:
            return t.replace(tzinfo=dt.timezone.utc).timestamp(), "naive"
        return t.timestamp(), "utc" if t.utcoffset() == dt.timedelta(0) else "offset"
    except (ValueError, OverflowError) as e:
        raise BadRequest(f"unreadable timestamp {s[:40]!a}") from e


def parse_amount(value) -> tuple[int, str]:
    """-> (positive minor units, issue). '1234.56' is a major-unit amount sent by mistake: 123456 minor units."""
    s = str(value).strip()
    if isinstance(value, bool) or not re.fullmatch(r"-?\d{1,18}(\.\d{1,2})?", s):
        raise BadRequest(f"unreadable amount {s[:40]!a}")
    if "." in s:
        whole, frac = s.lstrip("-").split(".")
        n, issue = int(whole) * 100 + int(frac.ljust(2, "0")), "decimal_string"
    else:
        n, issue = abs(int(s)), ""
    if s.startswith("-") or n == 0:
        issue = "non_positive"
    return max(n, 1), issue


def clean(raw: dict, received: float) -> dict:
    """Normalise one request. Every repair is recorded as a flag before anything is filled in."""
    asset = str(raw.get("asset") or "").strip().upper()
    if asset not in ("BTC", "INR"):
        raise BadRequest("asset must be BTC or INR")
    for k in ("tx_id", "sender_id"):
        if not raw.get(k):
            raise BadRequest(f"{k} is required")
    amount, issue = parse_amount(raw.get("amount_minor"))
    created, fmt = parse_time(raw.get("created_at_utc"))
    expires, _ = parse_time(raw.get("expires_at_utc"))
    before = expires <= created
    ist = created - received >= MAX_CLIENT_AHEAD and fmt in ("utc", "naive")
    if ist:
        created, expires = created - IST, expires - IST
    device, session, recipient = (str(raw.get(k) or "") for k in ("device_id", "session_id", "recipient_id"))
    return {
        "tx_id": str(raw["tx_id"]), "asset": asset, "amount_minor": amount, "sender_id": str(raw["sender_id"]),
        "recipient_id": recipient, "device_id": device, "session_id": session,
        "created": created, "expires": expires, "received": received, "time_format": fmt, "amount_issue": issue,
        "is_missing_device": int(not device), "is_missing_session": int(not session), "is_missing_recipient": int(not recipient),
        "is_digest_mismatch": int(request_digest(raw) != raw.get("request_digest")),
        "is_expires_before_created": int(before), "clock_skew_sec": round(created - received, 3),
        "is_ist_as_utc": int(ist), "is_bad_amount": int(bool(issue)),
    }


# ------------------------------------------------------------------ entity graph
class EntityGraph:
    """Sender -- device and sender -- recipient links. Senders never pay senders in this data, so the only paths
    between two accounts run through a shared device or a shared recipient."""

    def __init__(self):
        self.g = nx.Graph()

    def add(self, r: dict):
        s = "sender:" + r["sender_id"]
        for kind in ("device", "recipient"):
            v = r[f"{kind}_id"]
            if v:
                n = f"{kind}:{v}"
                d = self.g.get_edge_data(s, n)
                if d is None:
                    self.g.add_edge(s, n, count=1, first=r["received"], last=r["received"])
                else:
                    d["count"] += 1
                    d["last"] = r["received"]
                self.g.nodes[n].setdefault("first", r["received"])

    def other_senders(self, node: str, sender: str) -> int:
        if node not in self.g:
            return 0
        a = self.g.adj[node]
        return len(a) - (("sender:" + sender) in a)

    def linked_senders(self, sender: str, device: str) -> int:
        """Other accounts that used any device this sender has used, or is using now."""
        me = "sender:" + sender
        devs = {n for n in self.g.adj[me] if n.startswith("device:")} if me in self.g else set()
        if device:
            devs.add("device:" + device)
        out = set()
        for d in devs:
            if d in self.g:
                out.update(self.g.adj[d])
        return len(out - {me})

    def subgraph(self, r: dict, max_linked: int = 25) -> dict:
        """Two hops around one payment: sender -> its devices and recipients -> other senders sharing them."""
        me = "sender:" + r["sender_id"]
        focus = {"device:" + r["device_id"], "recipient:" + r["recipient_id"]} - {"device:", "recipient:"}
        hop1 = sorted(self.g.adj[me], key=lambda n: (n not in focus, -self.g.edges[me, n]["last"]))[:max_linked]
        nodes, edges, truncated = {me: 0}, [], len(self.g.adj[me]) > len(hop1)
        for n in hop1:
            nodes[n] = 1
            edges.append((me, n))
            linked = sorted((x for x in self.g.adj[n] if x != me), key=lambda x: -self.g.edges[x, n]["last"])
            room = max_linked if n in focus else 5
            truncated |= len(linked) > room
            for x in linked[:room]:
                nodes.setdefault(x, 2)
                edges.append((x, n))
        return {"nodes": [{"id": n.split(":", 1)[1], "type": n.split(":", 1)[0], "hop": h, "in_this_payment": n in focus or n == me}
                          for n, h in nodes.items()],
                "edges": [{"source": a.split(":", 1)[1], "target": b.split(":", 1)[1],
                           "relation": "used_device" if b.startswith("device:") else "paid",
                           "count": self.g.edges[a, b]["count"]} for a, b in edges],
                "truncated": truncated}


# ------------------------------------------------------------------ rolling state
class _Sender:
    __slots__ = ("n", "recent", "last", "recips", "devices", "sessions", "sin", "cos")

    def __init__(self):
        self.n, self.last, self.sin, self.cos = 0, None, 0.0, 0.0
        self.recent = deque()                      # (time, asset, amount, new_recipient) for 24 h
        self.recips, self.devices, self.sessions = {}, set(), set()


class EngineState:
    def __init__(self):
        self.senders: dict[str, _Sender] = {}
        self.amounts: dict[tuple, list] = {}       # (sender, asset) -> sorted past amounts
        self.graph = EntityGraph()

    def features(self, r: dict) -> dict:
        s = self.senders.get(r["sender_id"]) or _Sender()
        t = max(r["received"], s.last) if s.last is not None else r["received"]
        past = self.amounts.get((r["sender_id"], r["asset"]), [])
        la = math.log1p(r["amount_minor"])
        n10 = n1 = n24 = new1 = new24 = 0
        a10 = a1 = a24 = 0
        for ts, asset, amt, newr in reversed(s.recent):
            age = t - ts
            if age > H24:
                break
            same = amt if asset == r["asset"] else 0
            n24 += 1; a24 += same; new24 += newr
            if age <= H1:
                n1 += 1; a1 += same; new1 += newr
                if age <= M10:
                    n10 += 1; a10 += same
        median = (past[(len(past) - 1) // 2] + past[len(past) // 2]) / 2 if past else 0
        hour_dev = 0.0
        if s.n >= 3:
            a = 2 * math.pi * ((t + IST) % 86400) / 86400
            m = math.atan2(s.sin, s.cos)
            hour_dev = abs(math.atan2(math.sin(a - m), math.cos(a - m))) / math.pi
        rnode, g = "recipient:" + r["recipient_id"], self.graph
        first = g.g.nodes[rnode].get("first") if r["recipient_id"] and rnode in g.g else None
        return {
            "log_amount": la,
            "amount_vs_median": la - math.log1p(median) if past else 0.0,
            "amount_vs_max": la - math.log1p(past[-1]) if past else 0.0,
            "is_btc": int(r["asset"] == "BTC"),
            "tx_10m": n10, "tx_1h": n1, "tx_24h": n24,
            "amt_10m": math.log1p(a10), "amt_1h": math.log1p(a1), "amt_24h": math.log1p(a24),
            "secs_since_last": math.log1p(t - s.last) if s.last is not None else math.log1p(30 * H24),
            "is_new_recipient": int(s.n > 0 and r["recipient_id"] not in s.recips),
            "is_new_device": int(s.n > 0 and bool(r["device_id"]) and r["device_id"] not in s.devices),
            "is_new_session": int(bool(r["session_id"]) and r["session_id"] not in s.sessions),
            "recipient_times_paid": math.log1p(s.recips.get(r["recipient_id"], 0)),
            "new_recipients_1h": new1, "new_recipients_24h": new24,
            "hour_dev": hour_dev, "n_prior": math.log1p(s.n), "is_cold_start": int(s.n < 3),
            "device_other_senders": g.other_senders("device:" + r["device_id"], r["sender_id"]) if r["device_id"] else 0,
            "recipient_other_senders": math.log1p(g.other_senders(rnode, r["sender_id"])) if r["recipient_id"] else 0.0,
            "linked_senders": g.linked_senders(r["sender_id"], r["device_id"]),
            "recipient_age": math.log1p(max(0.0, t - first)) if first is not None else 0.0,
            "is_missing_device": r["is_missing_device"], "is_missing_session": r["is_missing_session"],
            "is_digest_mismatch": r["is_digest_mismatch"], "is_expires_before_created": r["is_expires_before_created"],
            "clock_skew_sec": max(-3600.0, min(14400.0, r["clock_skew_sec"])),
            "is_ist_as_utc": r["is_ist_as_utc"], "is_bad_amount": r["is_bad_amount"],
        }

    def observe(self, r: dict):
        """Add a request to the history. Call after features()."""
        s = self.senders.setdefault(r["sender_id"], _Sender())
        t = max(r["received"], s.last) if s.last is not None else r["received"]
        new = int(s.n > 0 and r["recipient_id"] not in s.recips)
        s.recent.append((t, r["asset"], r["amount_minor"], new))
        while s.recent[0][0] < t - H24:
            s.recent.popleft()
        s.n, s.last = s.n + 1, t
        a = 2 * math.pi * ((t + IST) % 86400) / 86400
        s.sin += math.sin(a); s.cos += math.cos(a)
        if r["recipient_id"]:
            s.recips[r["recipient_id"]] = s.recips.get(r["recipient_id"], 0) + 1
        if r["device_id"]:
            s.devices.add(r["device_id"])
        if r["session_id"]:
            s.sessions.add(r["session_id"])
        insort(self.amounts.setdefault((r["sender_id"], r["asset"]), []), r["amount_minor"])
        self.graph.add(r)

    def baseline(self, r: dict) -> dict:
        """What was normal for this sender before the payment, in plain numbers."""
        s = self.senders.get(r["sender_id"])
        past = self.amounts.get((r["sender_id"], r["asset"]), [])
        return {"prior_payments": s.n if s else 0, "known_devices": sorted(s.devices)[:10] if s else [],
                "distinct_recipients": len(s.recips) if s else 0,
                "median_amount_minor": past[len(past) // 2] if past else None, "largest_amount_minor": past[-1] if past else None}
