"""Case packs: evidence, 2-hop graph, timeline, summary, and the manifest that makes them tamper-evident.

A pack has five parts: case, timeline, graph, summary and evidence (one entry per evidence ID). The manifest holds the
SHA-256 of every part and every evidence entry; HMAC-SHA-256 over the manifest proves that it was issued here.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json

PARTS = ("case", "timeline", "graph", "summary")
ABSTAIN = "INSUFFICIENT_EVIDENCE"


# ------------------------------------------------------------------ canonical JSON, hashes, signatures
def _norm(v):
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_norm(x) for x in v]
    if isinstance(v, float) and v.is_integer() and abs(v) < 2 ** 53:
        return int(v)                               # JavaScript writes 5.0 as 5; both must hash the same
    return v


def canonical(obj) -> bytes:
    return json.dumps(_norm(obj), sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha256(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def sign(key: bytes, obj) -> str:
    return hmac.new(key, canonical(obj), hashlib.sha256).hexdigest()


def signature_ok(key: bytes, obj, signature) -> bool:
    return isinstance(signature, str) and hmac.compare_digest(sign(key, obj).encode(), signature.encode("utf-8", "replace"))


def make_token(key: bytes, tx_id: str, request_digest: str, decision: str, expires_at_utc: str) -> dict:
    payload = {"tx_id": tx_id, "request_digest": request_digest, "decision": decision, "expires_at_utc": expires_at_utc}
    return {"alg": "HMAC-SHA-256", "payload": payload, "signature": sign(key, payload)}


def token_allows_debit(key: bytes, token: dict, tx_id: str, request_digest: str, now: float) -> bool:
    """The check VAJRA Pay must run before it commits a debit. Anything unexpected means no debit."""
    try:
        p = token["payload"]
        expires = dt.datetime.fromisoformat(p["expires_at_utc"].replace("Z", "+00:00")).timestamp()
        return (signature_ok(key, p, token["signature"]) and p["decision"] == "ALLOW" and p["tx_id"] == tx_id
                and p["request_digest"] == request_digest and now < expires)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


# ------------------------------------------------------------------ formatting
def iso(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def money(asset: str, minor) -> str:
    if minor is None:
        return "none"
    if asset == "INR":
        return f"INR {minor // 100:,}.{minor % 100:02d}"
    return f"{minor // 10 ** 8}.{minor % 10 ** 8:08d}".rstrip("0").rstrip(".") + " BTC"


# ------------------------------------------------------------------ building a pack
def build_pack(raw, r, base, trust, risk, rules, graph, related, decision, token, decided_at, policy) -> dict:
    tx = r["tx_id"]
    ev = lambda n: f"EV-{tx}-{n:02d}"
    evidence = {
        ev(1): {"type": "request_as_received", "content": raw},
        ev(2): {"type": "arrival_and_cleaning", "content": {
            "received_at_utc": iso(r["received"]), "created_at_utc": iso(r["created"]), "expires_at_utc": iso(r["expires"]),
            "asset": r["asset"], "amount_minor": r["amount_minor"], "time_format": r["time_format"], "amount_issue": r["amount_issue"],
            **{k: r[k] for k in ("is_missing_device", "is_missing_session", "is_missing_recipient", "is_digest_mismatch",
                                 "is_expires_before_created", "is_ist_as_utc", "clock_skew_sec")}}},
        ev(3): {"type": "sender_baseline", "content": {**base, **trust}},
        ev(4): {"type": "model_score", "content": risk},
        ev(5): {"type": "policy_rules", "content": {"policy": policy, "checks": rules}},
        ev(6): {"type": "linked_accounts", "content": {
            k: risk["features"].get(k) for k in ("device_other_senders", "linked_senders")} | {
            "accounts_sharing_device": graph.pop("sharing_device"), "accounts_sharing_recipient": graph.pop("sharing_recipient"),
            "recipient_other_senders": graph.pop("recipient_other_senders")}},
        ev(7): {"type": "recent_activity", "content": {"window_hours": 24, "payments": related}},
        ev(8): {"type": "decision", "content": {
            "decision": decision, "decided_at_utc": iso(decided_at), "debit_authorised": decision == "ALLOW",
            "triggered_rules": [x["rule_id"] for x in rules if x["triggered"]], "token": token}},
    }
    timeline = [{"at_utc": p["at_utc"], "event": "earlier_payment", "detail": f"{p['tx_id']}: {p['amount']} to {p['recipient_id']}, {p['decision']}",
                 "evidence_id": ev(7)} for p in related]
    timeline += [
        {"at_utc": iso(r["created"]), "event": "request_created", "detail": f"{money(r['asset'], r['amount_minor'])} to {r['recipient_id'] or 'no recipient'}", "evidence_id": ev(2)},
        {"at_utc": iso(r["received"]), "event": "request_received", "detail": f"device {r['device_id'] or 'missing'}, session {r['session_id'] or 'missing'}", "evidence_id": ev(2)},
        {"at_utc": iso(decided_at), "event": "risk_scored", "detail": "model unavailable" if risk["risk_score"] is None else f"risk score {risk['risk_score']}", "evidence_id": ev(4)},
        *({"at_utc": iso(decided_at), "event": "rule_triggered", "detail": f"{x['rule_id']}: {x['detail']}", "evidence_id": ev(5)} for x in rules if x["triggered"]),
        {"at_utc": iso(decided_at), "event": "decision", "detail": decision, "evidence_id": ev(8)}]
    order = {e: i for i, e in enumerate(("earlier_payment", "request_created", "request_received", "risk_scored", "rule_triggered", "decision"))}
    timeline.sort(key=lambda e: (e["at_utc"], order[e["event"]]))
    pack = {"case": {"case_id": f"CASE-{tx}", "tx_id": tx, "sender_id": r["sender_id"], "decision": decision,
                     "flagged": decision != "ALLOW", "risk_score": risk["risk_score"], "opened_at_utc": iso(decided_at)},
            "timeline": timeline, "graph": {"evidence_id": ev(6), **graph}, "evidence": evidence}
    f = facts(pack)
    keep = ("decision", "transfer", "device", "recipient", "network", "result")
    pack["summary"] = [{"text": t, "evidence_id": e} for topic in keep for k, e, t in f if k == topic]
    return pack


def seal(key: bytes, pack: dict) -> dict:
    m = {"version": 1, "tx_id": pack["case"]["tx_id"], "sealed_at_utc": pack["case"]["opened_at_utc"], "hash": "SHA-256",
         "artifacts": _hashes(pack)}
    return {**pack, "manifest": m, "manifest_hmac": sign(key, m)}


def _hashes(pack):
    return {**{p: sha256(pack[p]) for p in PARTS}, **{k: sha256(v) for k, v in pack["evidence"].items()}}


# ------------------------------------------------------------------ verification
def _no_duplicates(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def _no_constant(name):
    raise ValueError(name)


def load_strict(body: bytes):
    return json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)


def verify_pack(key: bytes, tx_id: str, doc) -> list[str]:
    """-> list of problems; an empty list means VALID."""
    try:
        if not isinstance(doc, dict) or set(doc) != {*PARTS, "evidence", "manifest", "manifest_hmac"}:
            return ["the case pack is missing parts or has parts that were never issued"]
        problems = verify_manifest(key, tx_id, doc)
        want, have = doc["manifest"]["artifacts"], _hashes(doc)
        problems += [f"{k}: content does not match its SHA-256" for k in have if k in want and have[k] != want[k]]
        problems += [f"{k}: not listed in the manifest" for k in have if k not in want]
        problems += [f"{k}: listed in the manifest but missing" for k in want if k not in have]
        return problems
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return ["the case pack is malformed"]


def verify_manifest(key: bytes, tx_id: str, doc: dict) -> list[str]:
    problems = []
    if not signature_ok(key, doc["manifest"], doc["manifest_hmac"]):
        problems.append("manifest: HMAC-SHA-256 signature does not match")
    if doc["manifest"].get("tx_id") != tx_id:
        problems.append("manifest: belongs to a different transaction")
    return problems


# ------------------------------------------------------------------ facts: the only text the assistant may use
def facts(pack: dict) -> list[tuple[str, str, str]]:
    """-> (topic, evidence_id, sentence). Every sentence is filled in from one evidence entry."""
    by = {v["type"]: (k, v["content"]) for k, v in pack["evidence"].items()}
    (e1, req), (e2, arr), (e3, base), (e4, risk) = (by[k] for k in ("request_as_received", "arrival_and_cleaning", "sender_baseline", "model_score"))
    (e5, pol), (e6, net), (e7, act), (e8, dec) = (by[k] for k in ("policy_rules", "linked_accounts", "recent_activity", "decision"))
    a, amt = arr["asset"], money(arr["asset"], arr["amount_minor"])
    sender, recip, device = req["sender_id"], req.get("recipient_id") or "none given", req.get("device_id")
    fired = [c for c in pol["checks"] if c["triggered"]]
    out = [("decision", e8, f"The decision was {dec['decision']}.")]
    out += [("decision", e5, f"{c['rule_id']}: {c['detail']}.") for c in fired] or [("decision", e5, "No policy rule was triggered.")]
    out.append(("transfer", e2, f"{sender} asked to send {amt} to {recip}."))
    out.append(("transfer", e3, f"Before this, the sender's median {a} payment was {money(a, base['median_amount_minor'])} and the largest was {money(a, base['largest_amount_minor'])}, over {base['prior_payments']} earlier payments in all."))
    if device:
        out.append(("device", e3, f"Device {device} {'has' if base['device_trusted'] else 'has not'} been used in an earlier approved payment by this sender."))
    else:
        out.append(("device", e2, "The request did not include a device ID."))
    out.append(("device", e1, f"The session was {req.get('session_id') or 'not included'}."))
    out.append(("recipient", e3, f"Recipient {recip} {'has' if base['recipient_trusted'] else 'has not'} been paid by this sender in an earlier approved payment."))
    n, m = len(net["accounts_sharing_device"]), net["recipient_other_senders"]
    show = lambda ids: f" ({', '.join(ids[:5])}{', ...' if len(ids) > 5 else ''})" if ids else ""
    out.append(("network", e6, f"{n or 'No'} other account{'s' if n != 1 else ''} used the same device{show(net['accounts_sharing_device'])}."))
    out.append(("network", e6, f"{m or 'No'} other account{'s' if m != 1 else ''} paid the same recipient{show(net['accounts_sharing_recipient'])}."))
    if risk["risk_score"] is None:
        out.append(("risk", e4, "The model was unavailable, so no risk score was produced."))
    else:
        out.append(("risk", e4, f"The model's risk score was {risk['risk_score']} out of 100; {risk['hold_line']} or more means HOLD."))
        out.append(("risk", e4, "The strongest factors were " + ", ".join(f"{x['feature']} ({'raised' if x['effect'] > 0 else 'lowered'} the score)" for x in risk["top_factors"][:3]) + "."))
    p = pol["policy"]
    out.append(("policy", e5, f"Policy {p['version']}: ceilings are {money('INR', p['inr_ceiling_minor'])} and {money('BTC', p['btc_ceiling_minor'])} per payment."))
    out.append(("controls", e5, f"{len(pol['checks'])} policy rules were checked and {len(fired)} triggered{': ' + ', '.join(c['rule_id'] for c in fired) if fired else ''}."))
    out.append(("timeline", e2, f"The request was created at {arr['created_at_utc']} and received at {arr['received_at_utc']}."))
    k = len(act["payments"])
    out.append(("timeline", e7, f"The sender made {k or 'no'} other payment request{'s' if k != 1 else ''} in the 24 hours before it."))
    out.append(("timeline", e8, f"The decision {dec['decision']} was made at {dec['decided_at_utc']}."))
    out.append(("result", e8, f"VAJRA AI {'authorised' if dec['debit_authorised'] else 'did not authorise'} a debit. VAJRA Pay's own ledger is not part of this case."))
    out.append(("integrity", e2, f"The request's own digest {'did not match' if arr['is_digest_mismatch'] else 'matched'} its content on arrival."))
    gone = [n for n, k in (("device ID", "is_missing_device"), ("session ID", "is_missing_session"), ("recipient", "is_missing_recipient")) if arr[k]]
    out.append(("missing", e2, f"Missing from the request: {', '.join(gone)}." if gone else "The request had its device ID, session ID and recipient."))
    return out
