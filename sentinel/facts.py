"""Turns each verified evidence record into plain sentences. These sentences are the only text the assistant can answer with.

Free text written by a client or found in a document is never quoted here; it is counted, hashed or flagged instead.
"""
from __future__ import annotations

import re

from forensics import money

INSTRUCTION = re.compile(r"ignore (all|any|the|your|previous)|disregard|system prompt|you (are|must) now|override|mark (it|this) as (safe|verified)|reveal|do not (tell|report)", re.I)
yes = lambda v, a, b: a if v else b


def sentences(kind: str, d: dict, tx=None) -> list[tuple[str, str]]:
    """-> [(topic, sentence)]"""
    try:
        return _sentences(kind, d, tx)
    except (KeyError, TypeError, ValueError, AttributeError):
        return [("timeline", f"A {str(kind)[:40]} record was kept, but its fields could not be read.")]


def _sentences(kind, d, tx):
    if kind == "payment_requested":
        i = d["intent"]
        return [("transfer", f"{i['sender_id']} asked to send {money(i['asset'], i['amount_minor'])} to {i['recipient_id']} through {d['node']}."),
                ("recipient", f"The recipient was {i['recipient_id']}."), ("device", f"The request named device {i['device_id']} and session {i['session_id']}."),
                ("timeline", f"The payment was requested at {i['created_at_utc']} and was valid until {i['expires_at_utc']}.")]
    if kind == "risk_scored":
        b = d["baseline"]
        out = [("device", f"The sender's device {yes(b['device_trusted'], 'has', 'has not')} been used in an earlier approved payment."),
               ("recipient", f"This sender {yes(b['recipient_trusted'], 'has', 'has not')} paid the recipient in an earlier approved payment."),
               ("transfer", f"Before this, the sender's median {d['asset']} payment was {money(d['asset'], b['median_amount_minor'])} and the largest was {money(d['asset'], b['largest_amount_minor'])}.")]
        if d["risk_score"] is None:
            return [("risk", "The model was unavailable, so there is no risk score."), *out]
        return [("risk", f"The model's risk score was {d['risk_score']} out of 100; {d['hold_line']} or more means HOLD."),
                ("risk", "The strongest factors were " + ", ".join(f"{x['feature']} ({yes(x['effect'] > 0, 'raised', 'lowered')} the score)" for x in d["top_factors"][:3]) + "."), *out]
    if kind == "policy_checked":
        fired, p = [c for c in d["checks"] if c["triggered"]], d["policy"]
        return [("decision", f"{c['rule_id']}: {c['detail']}.") for c in fired] + [
            ("controls", f"{len(d['checks'])} policy rules were checked and {len(fired) or 'none'} triggered{': ' + ', '.join(c['rule_id'] for c in fired) if fired else ''}."),
            ("policy", f"Policy {p['version']} applied: {money('INR', p['inr_ceiling_minor'])} and {money('BTC', p['btc_ceiling_minor'])} per payment, with {p['approvals_required']} approvals needed above that.")]
    if kind == "linked_accounts":
        n, m = len(d["accounts_sharing_device"]), d["recipient_other_senders"]
        return [("network", f"{n or 'No'} other account{yes(n == 1, '', 's')} used the same device{': ' + ', '.join(d['accounts_sharing_device'][:5]) if n else ''}."),
                ("network", f"{m or 'No'} other account{yes(m == 1, '', 's')} paid the same recipient.")]
    if kind == "decision_signed":
        by = f" after approval by {' and '.join(d['approvals'])}" if d["approvals"] else ""
        return [("decision", f"The signed decision {d['decision_id']} was {d['decision']}{by}."), ("integrity", f"The decision was signed with {d['signature']} by the risk service and expired at {d['expires_at_utc']}."),
                ("timeline", f"The risk service signed {d['decision']} at policy version {d['policy_version']}.")]
    if kind == "approval_recorded":
        return [("decision", f"{d['by']} approved the payment ({len(d['approvals'])} of {d['needed']} approvals).")]
    if kind == "approval_refused":
        return [("decision", f"An approval by {d['by']} was refused because {d['why']}.")]
    if kind == "settled":
        return [("result", f"The ledger committed the payment: {money(d['asset'], d['amount_minor'])} was debited, and the balance went from {money(d['asset'], d['balance_before'])} to {money(d['asset'], d['balance_after'])} (journal entry {d['journal_seq']})."),
                ("timeline", f"The ledger committed journal entry {d['journal_seq']}.")]
    if kind == "settlement_refused":
        a = d["asset"] if d["asset"] in ("INR", "BTC") else None
        return [("result", f"The ledger refused to settle and debited nothing{'; the balance stayed at ' + money(a, d['balance_minor']) if a else ''}. Failed checks: {', '.join(d['failed_checks'])}."),
                *([("integrity", "The ledger was offered a decision whose signature or content did not verify.")] if {"DECISION_SIGNED_BY_RISK", "INTENT_UNCHANGED", "SCOPE_MATCHES"} & set(d["failed_checks"]) else []),
                ("timeline", f"The ledger refused a settlement sent through {d['via']}.")]
    if kind == "settlement_repeated":
        return [("result", "The same payment was sent to the ledger again; the first result was returned and nothing more was debited.")]
    if kind == "ledger_observed":
        n, a = d["journal_entries"], d["asset"]
        return [("result", f"An independent read of the ledger file found {n or 'no'} entr{'y' if n == 1 else 'ies'} for this payment and a balance of {money(a, d['balance_minor'])}.")]
    if kind == "payment_state":
        out = [("timeline", f"The payment moved from {d['from']} to {d['to']}{': ' + d['note'] if d['note'] else ''}.")]
        return out + ([("result", f"The payment ended as {d['to']}{': ' + d['note'] if d['note'] else ''}.")] if d["to"] in ("EXPIRED", "HELD", "DENIED") else [])
    if kind == "compensated":
        return [("recovery", f"{d['by']} returned {money(d['asset'], d['amount_minor'])} with a new linked entry {d['journal_seq']}; the original entry was kept."), ("result", f"The payment was later compensated by journal entry {d['journal_seq']}.")]
    if kind == "intent_conflict":
        return [("integrity", "A different request was offered under the same transaction ID and was refused.")]
    if kind == "access_denied":
        who = d.get("peer") or d.get("user") or "an unauthenticated caller"
        return [("identity", f"Access to {d['what']} was denied to {who}: {d['why']}."), ("timeline", f"Access to {d['what']} was denied to {who}.")]
    if kind == "channel_refused":
        return [("identity", f"A connection was refused: {d['why']}.")]
    if kind == "incident_opened":
        return [("containment", f"An incident was opened for {d['target']} after a signal from {d['signal_from']}: {d['reason']}."), ("timeline", f"An incident was opened for {d['target']}.")]
    if kind == "quarantine_enforced":
        return [("containment", f"The controller cut {d['target']} ({d['address']}) off at the firewall and revoked its key in {d['enforced_in_ms']} ms."),
                ("identity", f"The service key {d['revoked_key']} of {d['target']} was revoked."), ("timeline", f"{d['target']} was quarantined.")]
    if kind == "probe_result":
        bad = [p for p in d["probes"] if p["reached"] != p["expected"]]
        s = "; ".join(f"{p['from']} to {p['to']} {yes(p['reached'], 'reached', 'blocked')}" for p in d["probes"][:8])
        return [("containment", f"Independent probes {yes(bad, 'found a problem', 'matched the expected result')}: {s}."), ("timeline", f"Independent probes ran: {len(d['probes'])} paths tested.")]
    if kind == "snapshot_kept":
        n = d["records_never_sent"]
        return [("containment", f"The old state of {d['target']} was kept aside before the rebuild; {n or 'none'} of its records {yes(n == 1, 'was', 'were')} cut off before reaching the vault."), ("timeline", f"The old state of {d['target']} was kept aside.")]
    if kind == "workload_enrolled":
        return [("recovery", f"{d['target']} was rebuilt and enrolled with a new key {d['key']}."), ("timeline", f"{d['target']} was enrolled.")]
    if kind == "release_refused":
        return [("recovery", f"Release of {d['target']} was refused. Failed checks: {', '.join(k for k, v in d['checks'].items() if not v)}."), ("timeline", f"Release of {d['target']} was refused.")]
    if kind == "release_requested":
        return [("recovery", f"{d['by']} requested the release of {d['target']}; it needs {d['needs']}.")]
    if kind == "release_done":
        return [("recovery", f"{d['target']} was released after approval by {' and '.join(d['by'])}, with every health check passed."), ("timeline", f"{d['target']} was released.")]
    if kind == "document":
        return [("integrity", f"A document ({d['size']} bytes, SHA-256 {d['content_sha256'][:16]}...) was attached; its text is treated as data" + yes(d["suspicious"], " and was flagged because it contains instruction-like text.", "."))]
    if kind == "alert":
        return [("timeline", f"An alert was raised about {d['target']}: {d['type']}.")]
    if kind == "monitoring_lost":
        return [("containment", "The monitoring heartbeat stopped, so payments are held until it returns.")]
    return [("timeline", f"A {kind.replace('_', ' ')} record was kept.")]


def headline(kind, d) -> str:
    """One line for the terminal."""
    extra = {"auth_failed": lambda: f"Wrong password for {d['user']}.", "auth_throttled": lambda: f"{d['user']} is locked out for a minute after {d['recent_failures']} failures.",
             "rate_limited": lambda: f"Requests from {d['who']} are over the limit ({d['refused_so_far']} refused).", "policy_rejected": lambda: f"Policy change refused: {d['why']}. Version {d['active_version']} stays active.",
             "policy_activated": lambda: f"Policy version {d['version']} is active.", "session_revoked": lambda: f"Session {d['session']} was revoked.", "session_issued": lambda: f"{d['user']} signed in ({d['session']}).",
             "model_rejected": lambda: f"Model refused: {d['why']}. Every payment is held.", "model_loaded": lambda: f"Approved model {d['version']} loaded.", "request_rejected": lambda: f"Invalid request to {d['what']} refused.",
             "ledger_reconciled": lambda: f"Ledger reconciled: {d['entries']} entries, {len(d['problems'])} problems.", "cross_origin_refused": lambda: "A cross-origin request was refused.",
             "redirect_refused": lambda: "An unapproved return address was refused.", "enrol_refused": lambda: f"Enrolment of {d['target']} refused: {d['why']}.", "monitoring_restored": lambda: "Monitoring is back.",
             "admission": lambda: f"Release gate: {d['artifact']} {'admitted' if d['admitted'] else 'refused'}" + (f" ({d['why']})." if d.get("why") else "."),
             "provenance_conflict": lambda: f"Evidence from {d['authenticated_as']} claimed to be from {d['claimed']}; marked untrusted."}
    try:
        return extra[kind]() if kind in extra else sentences(kind, d)[0][1]
    except (KeyError, TypeError, IndexError):
        return kind.replace("_", " ")
