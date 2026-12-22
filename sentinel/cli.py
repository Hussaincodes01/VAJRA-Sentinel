"""vajra: run the lab, attack it, and inspect the proof."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from forensics import canonical, money
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .common import HOME, NET, PAY_NODES
from .lab import Lab, LabError, image_digest
from .pqc import KEM_ALG, SIG_ALG
from .render import case_html, plain

con = Console(highlight=False)
MARK = {"PASS": "[bold green]PASS[/]", "FAIL": "[bold red]FAIL[/]", "BLOCKED": "[bold yellow]BLOCKED[/]", "NOT RUN": "[dim]NOT RUN[/]"}
safe = lambda v: escape(plain(v))
clock = lambda t: (t or "")[11:23]
STATES = {"COMMITTED": "green", "HELD": "yellow", "PENDING": "yellow", "ACTIVE": "green", "QUARANTINED": "red", "ok": "green", "degraded": "yellow"}
color = lambda s: f"[{STATES.get(s, 'red')}]{safe(s)}[/]"


def lab() -> Lab:
    l = Lab()
    l.require()
    return l


def table(*cols, title=None):
    t = Table(title=title, title_justify="left", title_style="bold", box=None, pad_edge=False, header_style="dim")
    for c in cols:
        t.add_column(c, overflow="fold")
    return t


# ------------------------------------------------------------------ lab
def cmd_up(a):
    t0 = time.time()
    Lab().up(lambda s: con.print(f"[dim]·[/] {s}"))
    con.print(f"[bold green]The lab is up[/] in {time.time() - t0:.0f} s. Try: vajra attack run REH-A")


def cmd_serve(a):
    import os
    import secrets
    from .console import serve
    l = Lab()
    if not all(l.running(n) for n in NET):
        cmd_up(a)
    token = os.environ.get("VAJRA_CONSOLE_TOKEN") or secrets.token_urlsafe(24)
    if len(token) < 20:
        raise LabError("VAJRA_CONSOLE_TOKEN must have at least 20 characters")
    if a.host not in ("127.0.0.1", "localhost", "::1"):
        con.print("[yellow]This listens beyond this machine, over plain HTTP. Only do that inside a container or behind TLS.[/]")
    con.print(f"[bold green]Console API[/] http://{a.host}:{a.port}/api/v1   schema: /openapi.json\n[bold]Token[/]       {token}\n[bold]UI origins[/]  {', '.join(a.ui)}\n[dim]Ctrl+C stops the API; the lab keeps running.[/]")
    serve(a.host, a.port, token, a.ui)


def cmd_schema(a):
    from .schema import write
    for f in write(Path(a.out), None):
        con.print(f"Wrote {f}")


def cmd_down(a):
    Lab().down()
    con.print("The lab is stopped. Its records stay in " + str(HOME))


def cmd_status(a):
    l = lab()
    s, last = l.status(), l.last_event()
    t = table("service", "state", "health", "key", title="Services")
    for w in s["workloads"]:
        t.add_row(w["name"], color(w["status"]), color(s["health"].get(w["name"], "ok" if w["name"] == "monitor" and s["monitor_ok"] else "down")), w["kid"])
    con.print(t)
    c = l.counters()
    con.print(f"\n[bold]Policy[/]        {safe(s['policy']['name'])} v{s['policy']['version']}, digest {s['policy']['digest'][:16]}")
    con.print(f"[bold]Cryptography[/]  {SIG_ALG} signatures, {KEM_ALG} key exchange, AES-256-GCM")
    con.print(f"[bold]Firewall[/]      {sum(v for k, v in c.items() if k.startswith('deny'))} packets refused by default, {c['quarantine_in'] + c['quarantine_out']} dropped by quarantine")
    con.print(f"[bold]Release[/]       {'matches its signed manifest' if image_digest(HOME / 'release') == l.manifest()['image_digest'] else '[red]differs from its signed manifest[/]'}")
    con.print(f"[bold]Evidence[/]      {last} records")
    if s["incidents"]:
        t = table("incident", "target", "opened", "status", title="\nIncidents")
        for i in s["incidents"][:8]:
            t.add_row(i["id"], i["target"], time.strftime("%H:%M:%S", time.gmtime(i["opened"])) + " UTC", "[green]closed[/]" if i["closed"] else "[red]contained[/]" if i["contained"] else "[red]open[/]")
        con.print(t)


def cmd_watch(a):
    l, n = lab(), 0
    n = max(0, l.last_event() - a.last)
    con.print("[dim]Live evidence. Press Ctrl+C to stop.[/]")
    try:
        while True:
            for e in l.events(after=n):
                n = e["n"]
                con.print(f"[dim]{clock(e['ingest_utc'])}[/] [cyan]{e['id']}[/] {safe(e['source']):<10} " + (f"[red]{safe(e['status'])}[/] " if e["status"] != "verified" else "") + safe(e["text"]))
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass


# ------------------------------------------------------------------ attacks
def pick(words):
    from .cases import CATALOG
    out = []
    for w in words or ["all"]:
        u = w.upper()
        hit = [i for i, c in CATALOG.items() if u in ("ALL", i, c["priority"]) or i.rsplit("-", 1)[0] == u or (u == "BASELINE" and i[0] == "B" and i[1].isdigit())]
        if not hit:
            raise LabError(f"no case called {w}. See: vajra attack list")
        out += [h for h in hit if h not in out]
    return out


def cmd_attack_list(a):
    from .cases import CATALOG
    t = table("case", "priority", "attack", "area")
    for i in pick(a.cases):
        c = CATALOG[i]
        t.add_row(i, c["priority"], safe(c["title"]), safe(c["area"]))
    con.print(t)


def show(brief):
    def say(kind, *x):
        if brief:
            return
        if kind == "step":
            con.print(f"\n  [bold]{safe(x[0])}[/]")
        elif kind == "check":
            con.print(f"  {'[green]✓[/]' if x[1] else '[bold red]✗[/]'} {safe(x[0])}" + (f"\n    [dim]{safe(x[2])[:220]}[/]" if x[2] else ""))
        elif kind == "note":
            con.print(f"  [dim]note: {safe(x[0])}[/]")
    return say


def cmd_attack_run(a):
    from . import cases
    l, ids, res = lab(), pick(a.cases), []
    run_id = time.strftime("run-%Y%m%d-%H%M%S")
    for n, i in enumerate(ids, 1):
        c = cases.CATALOG[i]
        if not a.brief:
            con.rule(f"[bold]{i}[/] {safe(c['title'])}", align="left")
            con.print(f"  [bold]Attack[/]    {safe(c['stimulus'])}\n  [bold]Expected[/]  {safe(c['expected'])}\n")
        r = cases.run(l, i, run_id, show(a.brief))
        res.append(r)
        if a.brief:
            con.print(f"{n:>3}/{len(ids)}  {i:<8} {MARK[r['status']]}  {safe(c['title'])} [dim]{len(r['checks'])} checks, {r['seconds']:.1f} s[/]")
            for x in r["checks"]:
                if not x["ok"]:
                    con.print(f"         [red]✗ {safe(x['check'])}[/] [dim]{safe(x['seen'])}[/]")
        else:
            if r["analysis"]:
                con.print(f"\n  [bold]Case[/]      {r['analysis']['case_id']}  [dim]vajra case show {r['analysis']['case_id']}[/]")
                for g in r["analysis"]["gaps"]:
                    con.print(f"  [yellow]gap[/]       {safe(g)}")
            if r["evidence_ids"]:
                con.print(f"  [bold]Evidence[/]  {len(r['evidence_ids'])} records: {', '.join(r['evidence_ids'][:6])}{' ...' if len(r['evidence_ids']) > 6 else ''}")
            for k, v in r["timings_ms"].items():
                con.print(f"  [bold]Timing[/]    {k.replace('_', ' ')}: {v} ms")
            con.print(f"  [bold]Result[/]    {MARK[r['status']]} in {r['seconds']:.1f} s\n")
    write_report(run_id, res)
    summary(run_id, res)
    return 0 if all(r["status"] == "PASS" for r in res) else 1


def summary(run_id, res):
    from .cases import CATALOG
    n = lambda s: sum(r["status"] == s for r in res)
    con.rule(align="left", title=f"[bold]{run_id}[/]")
    con.print(f"{MARK['PASS']} {n('PASS')}   {MARK['FAIL']} {n('FAIL')}   {MARK['BLOCKED']} {n('BLOCKED')}   {MARK['NOT RUN']} {len(CATALOG) - len(res)}   [dim]{sum(len(r['checks']) for r in res)} checks[/]")
    for r in res:
        if r["status"] != "PASS":
            con.print(f"  {MARK[r['status']]} {r['test_id']}: {safe(r['reason'] or '; '.join(x['check'] for x in r['checks'] if not x['ok']))}")
    con.print(f"[dim]Results: {HOME}/runs/{run_id}/report.md[/]")


def write_report(run_id, res):
    from .cases import CATALOG
    d, by = HOME / "runs" / run_id, {r["test_id"]: r for r in res}
    n = lambda s, p=None: sum(r["status"] == s and p in (None, r["priority"]) for r in res)
    left = [i for i in CATALOG if i not in by]
    gate = not left and all(r["status"] == "PASS" for r in res)
    out = [f"# VAJRA Sentinel run {run_id}", "", f"Image digest `{res[0]['image_digest'][:32]}`. Started {res[0]['started_utc']}.", "", "| | PASS | FAIL | BLOCKED | NOT RUN |", "|---|---|---|---|---|",
           *(f"| {p} | {n('PASS', p)} | {n('FAIL', p)} | {n('BLOCKED', p)} | {sum(CATALOG[i]['priority'] == p for i in left)} |" for p in ("P0", "P1")), "",
           f"Release gate: **{'open' if gate else 'closed'}**. " + ("Every case passed." if gate else "It opens only when every case has run and passed."), "", "| Case | Result | Attack | Checks | Seconds | Evidence |", "|---|---|---|---|---|---|"]
    for i, c in CATALOG.items():
        r = by.get(i)
        out.append(f"| {i} ({c['priority']}) | {r['status'] if r else 'NOT RUN'} | {c['title']} | " + (f"{sum(x['ok'] for x in r['checks'])}/{len(r['checks'])} | {r['seconds']} | {len(r['evidence_ids'])} records |" if r else "| | |"))
    t = {k: v for r in res for k, v in r["timings_ms"].items()}
    out += ["", "## Timings", "", *(f"- {k.replace('_', ' ')}: {v} ms" for k, v in t.items())] if t else []
    (d / "report.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    (d / "report.json").write_text(json.dumps({"run_id": run_id, "release_gate": gate, "counts": {s: n(s) for s in ("PASS", "FAIL", "BLOCKED")} | {"NOT RUN": len(left)}, "results": res}, indent=1, ensure_ascii=False), encoding="utf-8")


def cmd_report(a):
    runs = sorted((HOME / "runs").glob("run-*/report.json"))
    if not runs:
        raise LabError("no runs yet. Start with: vajra attack run all --brief")
    r = json.loads((HOME / "runs" / a.run / "report.json" if a.run else runs[-1]).read_text(encoding="utf-8"))
    summary(r["run_id"], r["results"])
    con.print(f"Release gate: {'[bold green]open[/]' if r['release_gate'] else '[bold red]closed[/]'}")


# ------------------------------------------------------------------ cases, evidence, handoffs
def investigators(l):
    return [u for u, d in l.users().items() if d["role"] == "investigator" and (u in ("inv-1", "inv-x", "inv-b") or u == f"inv-{d['tenant']}")]


def investigator(l, cid):
    for who in investigators(l):
        st, c = l.api("vault", "GET", f"/v1/cases/{cid}", token=l.login(who))
        if st == 200:
            return who, c
    raise LabError(f"no case called {cid}. See: vajra case list")


def cid(v):
    v = v.upper()
    return v if v.startswith("CASE-") else f"CASE-{v}"


def cmd_case_list(a):
    l, t = lab(), table("case", "organisation", "opened (UTC)")
    rows = {}
    for who in investigators(l):
        for c in l.api("vault", "GET", "/v1/cases", token=l.login(who))[1]["cases"]:
            rows[c["case_id"]] = c
    for c in sorted(rows.values(), key=lambda c: c["opened"], reverse=True)[:a.last]:
        t.add_row(c["case_id"], c["tenant"] or "platform incident", c["opened"][:19].replace("T", " "))
    con.print(t)


def cmd_case_show(a):
    l = lab()
    who, c = investigator(l, cid(a.case))
    con.print(f"[bold]{c['case_id']}[/]  {'[green]every record verified[/]' if c['intact'] else '[bold red]a record failed verification[/]'}\n")
    t = table("time", "record", "source", "what happened", title="Timeline")
    for e in c["timeline"]:
        t.add_row(clock(e["event_utc"]), f"[cyan]{e['id']}[/]", safe(e["source"]), safe(e["text"]) + (f" [yellow]({safe('; '.join(e['flags']))})[/]" if e["flags"] else ""))
    con.print(t)
    con.print("\n[bold]Gaps[/]  " + ("; ".join(safe(g) for g in c["gaps"]) or "none"))
    con.print(f"\n[dim]Ask about it: vajra case ask {c['case_id']} \"why was it stopped?\"   Hand it over: vajra handoff {c['case_id']}[/]")


def cmd_case_ask(a):
    l = lab()
    who, _ = investigator(l, cid(a.case))
    st, r = l.api("vault", "POST", f"/v1/cases/{cid(a.case)}/ask", {"question": " ".join(a.question)}, l.login(who))
    if st != 200:
        raise LabError(str(r["detail"]))
    con.print(safe(r["answer"]) if r["status"] == "ANSWERED" else f"[yellow]INSUFFICIENT_EVIDENCE[/]: {safe(r['reason'])}.")
    if r["gaps"]:
        con.print("[dim]Gaps: " + safe("; ".join(r["gaps"])) + "[/]")


def cmd_evidence(a):
    l = lab()
    e = next((e for e in l.events() if e["id"] == a.id.upper()), None)
    if not e:
        raise LabError(f"no record called {a.id}")
    for k in ("id", "kind", "source", "status", "event_utc", "ingest_utc", "tx_id", "incident_id", "sha256"):
        con.print(f"[bold]{k:<12}[/] {safe(e[k])}")
    con.print(f"[bold]{'text':<12}[/] {safe(e['text'])}")
    con.print(safe(json.dumps(e["data"], ensure_ascii=True)) if a.raw else "[dim]Add --raw for the full record.[/]")


def cmd_trace(a):
    """Every handoff from one party to the next, with the record that proves it."""
    from .console import handoffs
    h = handoffs(lab(), a.id)
    if not h:
        raise LabError(f"nothing is recorded about {a.id}")
    t = table("time", "from", "to", "handed over", "result", "record", "SHA-256", title=f"Handoffs for {plain(a.id).upper()}")
    for x in h:
        t.add_row(clock(x["at_utc"]), x["sender"], x["receiver"], x["item"], safe(x["result"]), f"[cyan]{x['evidence_id']}[/]", x["sha256"][:12])
    con.print(t)
    con.print(f"\n[dim]Every arrow between services crossed a {KEM_ALG} channel, and every record carries its source's {SIG_ALG} signature.[/]")


def cmd_handoff(a):
    from .vault import verify_handoff
    l = lab()
    who, c = investigator(l, cid(a.case))
    st, d = l.api("vault", "GET", f"/v1/cases/{cid(a.case)}/export", token=l.login(who))
    if st != 200:
        raise LabError(str(d["detail"]))
    raw, out = canonical(d), Path(a.out or f"{cid(a.case)}.handoff.json")
    out.write_bytes(raw)
    out.with_suffix(".html").write_text(case_html(c), encoding="utf-8")
    keys = out.with_name("vajra-public-keys.json")
    keys.write_text((HOME / "trust.json").read_text())
    bad = verify_handoff(raw, l.trust, l.trust("vault"))
    con.print(f"[bold]Handoff for {d['case_id']}[/]\n  {len(d['evidence'])} records, {len(d['custody'])} custody entries, exported by {who} at {d['exported_at_utc']}\n  Merkle root {d['checkpoint']['body']['merkle_root'][:32]}...\n  Sealed with {d['seal']['alg']}\n\n[bold]Findings[/]")
    for s in d["summary"][:14]:
        con.print(f"  • {safe(s['text'])} [cyan]\\[{s['evidence_id']}][/]")
    con.print("[bold]Still open[/]\n  " + ("\n  ".join("• " + safe(g) for g in d["gaps"]) or "nothing is missing"))
    con.print(f"\nOffline check: {'[bold red]TAMPERED[/]' if bad else '[bold green]VALID[/]'}\nWrote {out}, {out.with_suffix('.html')} and {keys}")
    con.print(f"[dim]The receiver can check it without the lab: vajra verify {out} --keys {keys}[/]")


def cmd_verify(a):
    from .common import Trust
    from .vault import verify_handoff
    if a.file:
        trust = Trust(Path(a.keys) if a.keys else None)
        raw = Path(a.file).read_bytes()
        if a.flip is not None:
            i = a.flip % len(raw)
            raw = raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]
            con.print(f"[dim]Checking a copy with one bit changed at byte {i}[/]")
        bad = verify_handoff(raw, trust, trust("vault"))
        con.print("[bold red]TAMPERED[/]" if bad else "[bold green]VALID[/]", *(f"\n  {safe(b)}" for b in bad[:5]))
        return 1 if bad else 0
    from .ledger import verify_ledger
    l = lab()
    v, b = l.client("vault", "admin", "observer").ok("GET", "/v1/verify"), verify_ledger(HOME / "state/ledger/ledger.db", l.trust)
    con.print(f"Evidence vault  {'[bold green]VALID[/]' if v['status'] == 'VALID' else '[bold red]TAMPERED[/]'}  {v['records']} records")
    con.print(f"Ledger          {'[bold red]TAMPERED[/]' if b else '[bold green]VALID[/]'}  {l.entries()} journal entries")
    for x in v["problems"] + b:
        con.print(f"  [red]{safe(x)}[/]")
    return 1 if b or v["problems"] else 0


# ------------------------------------------------------------------ hands-on
def cmd_tenant(a):
    l = lab()
    v = l.add_tenant(a.name, inr_ceiling_minor=a.inr * 100, inr_daily_minor=a.inr * 500, btc_ceiling_minor=round(a.btc * 1e8), btc_daily_minor=round(a.btc * 5e8))
    con.print(f"{a.name} is protected under signed policy version {v}: INR {a.inr:,} and {a.btc} BTC per payment, five times that per day, two approvers above it.\n[dim]Next: vajra customer U-1 --tenant {a.name}[/]")


def cmd_controls(a):
    rows = json.loads((Path(__file__).parent / "cases/controls.json").read_text(encoding="utf-8"))
    t = table("control", "status", "enforced in", "proved by")
    for r in rows:
        t.add_row(f"{r['id']} {safe(r['control'])}", f"[{ {'implemented': 'green', 'partial': 'yellow'}.get(r['status'], 'red')}]{r['status']}[/]", r["code"], " ".join(r["cases"]) + (f"  [dim]{safe(r['note'])}[/]" if r.get("note") else ""))
    con.print(t)


def cmd_customer(a):
    l = lab()
    if a.tenant not in l.policy()["tenants"]:
        raise LabError(f"no tenant called {a.tenant}. Add it: vajra tenant {a.tenant}")
    l.user(a.id, a.tenant, btc=7_000_000, inr=1_000_000, history=True)
    con.print(f"{a.id} has 0.07 BTC and INR 10,000.00 at {a.tenant}, and a normal payment history on device D-{a.id}.")


def cmd_pay(a):
    from decimal import Decimal, InvalidOperation
    l = lab()
    try:
        n = Decimal(a.amount) * (10 ** 8 if a.asset == "BTC" else 100)
    except InvalidOperation:
        raise LabError("the amount must be a number") from None
    if n != n.to_integral_value():
        raise LabError("the amount has too many decimal places")
    if a.user not in l.users():
        raise LabError(f"no customer called {a.user}. Create one: vajra customer {a.user}")
    st, r = l.pay(a.user, a.asset, int(n), a.to, node=a.node, device=a.device)
    if st != 200:
        raise LabError(f"refused ({st}): {r['detail']}")
    d = r["decision"]
    con.print(f"[bold]{r['tx_id']}[/]  {color(r['state'])}  {money(a.asset, int(n))} to {safe(a.to)}" + (f"\n  risk score {d['risk_score']}, decision {d['decision']}" if d else "") + (f"\n  {safe(r['note'])}" if r["note"] else ""))
    con.print(f"  ledger file: {money('BTC', l.balance(a.user, 'BTC'))}, {money('INR', l.balance(a.user))}\n[dim]  vajra trace {r['tx_id']}[/]")


def cmd_quarantine(a):
    l = lab()
    st, r = l.api("controller", "POST", "/v1/quarantine", {"target": a.node, "reason": a.reason}, l.login("admin-1", fresh=True))
    if st != 200:
        raise LabError(str(r["detail"]))
    con.print(f"{a.node} is isolated: incident {r['incident_id']}" + (f", enforced in {r['enforced_in_ms']} ms" if "enforced_in_ms" in r else ""))
    for p in l.probe([(a.node, s, None, False) for s in NET if s not in (a.node, "monitor")], r["incident_id"]):
        con.print(f"  {p['from']} → {p['to']:<11} {'[bold red]reached[/]' if p['reached'] else '[green]blocked[/]'}")


def cmd_release(a):
    l = lab()
    con.print("Rebuilding from the signed image with a new key")
    l.rebuild(a.node)
    r = l.release(a.node)
    con.print(f"{a.node} is released by admin-1 and admin-2. Checks: " + ", ".join(k.replace("_", " ") for k in r["checks"]))


def cmd_train(a):
    from .training import train
    r = train(Path(a.data) if a.data else None, Path(a.work), con.print)
    con.print(f"\n{'[bold green]Promoted[/]' if r['promoted'] else '[bold yellow]Not promoted[/]: ' + safe('; '.join(r['why']))}\n  val PR-AUC {r['val_pr_auc']}, test PR-AUC {r['test_pr_auc']}, dataset {r['dataset_sha256'][:16]}")
    if r["promoted"]:
        con.print("[dim]Run vajra up again to sign the new model into the release.[/]")


def main(argv=None):
    p = argparse.ArgumentParser(prog="vajra", description="VAJRA Sentinel: a security layer for payment apps, and the lab that attacks it. Synthetic data only.")
    s = p.add_subparsers(required=True, metavar="command")

    def add(name, f, help, parent=s):
        q = parent.add_parser(name, help=help, description=help)
        q.set_defaults(f=f)
        return q
    add("up", cmd_up, "build and start the lab (needs root)")
    add("down", cmd_down, "stop the lab")
    q = add("serve", cmd_serve, "run the console API for a web UI (starts the lab if needed)")
    q.add_argument("--host", default="127.0.0.1")
    q.add_argument("--port", type=int, default=8700)
    q.add_argument("--ui", nargs="+", default=["http://localhost:3000", "http://localhost:5173"], help="browser addresses that may call the API")
    add("schema", cmd_schema, "write the API's OpenAPI and JSON Schema files").add_argument("--out", default="docs/ui")
    add("status", cmd_status, "services, policy, firewall and incidents")
    add("watch", cmd_watch, "follow the evidence as it arrives").add_argument("--last", type=int, default=15)
    at = s.add_parser("attack", help="list or run attacks").add_subparsers(required=True, metavar="action")
    add("list", cmd_attack_list, "every attack in the catalog", at).add_argument("cases", nargs="*")
    q = add("run", cmd_attack_run, "run attacks: IDs, a family such as BR, P0, P1, baseline or all", at)
    q.add_argument("cases", nargs="+")
    q.add_argument("--brief", action="store_true", help="one line per case")
    add("report", cmd_report, "the latest run, or a named one").add_argument("run", nargs="?")
    c = s.add_parser("case", help="read a case or ask about it").add_subparsers(required=True, metavar="action")
    add("list", cmd_case_list, "recent cases", c).add_argument("--last", type=int, default=20)
    add("show", cmd_case_show, "timeline and gaps", c).add_argument("case")
    q = add("ask", cmd_case_ask, "a cited answer, or INSUFFICIENT_EVIDENCE", c)
    q.add_argument("case")
    q.add_argument("question", nargs="+")
    q = add("evidence", cmd_evidence, "one record")
    q.add_argument("id")
    q.add_argument("--raw", action="store_true")
    add("trace", cmd_trace, "every handoff of a payment or incident, service by service").add_argument("id")
    q = add("handoff", cmd_handoff, "export a sealed case for another investigator")
    q.add_argument("case")
    q.add_argument("--out")
    q = add("verify", cmd_verify, "verify an exported case, or the live vault and ledger")
    q.add_argument("file", nargs="?")
    q.add_argument("--keys", help="the public keys file that came with the case")
    q.add_argument("--flip", type=int, help="first change one bit at this byte, to see it detected")
    add("controls", cmd_controls, "every defence, where it is enforced and which attack proves it")
    q = add("tenant", cmd_tenant, "put another payment app behind the layer, with its own limits")
    q.add_argument("name")
    q.add_argument("--inr", type=int, default=5000, help="ceiling per payment, in rupees")
    q.add_argument("--btc", type=float, default=0.01, help="ceiling per payment, in BTC")
    q = add("customer", cmd_customer, "create a synthetic customer")
    q.add_argument("id")
    q.add_argument("--tenant", default="bank")
    q = add("pay", cmd_pay, "make a synthetic payment")
    q.add_argument("user")
    q.add_argument("amount")
    q.add_argument("asset", type=str.upper, choices=("INR", "BTC"))
    q.add_argument("to")
    q.add_argument("--node", default="pay-b", choices=PAY_NODES)
    q.add_argument("--device")
    q = add("quarantine", cmd_quarantine, "isolate a Pay node and probe it")
    q.add_argument("node", choices=PAY_NODES)
    q.add_argument("--reason", default="operator request")
    add("release", cmd_release, "rebuild a quarantined node and release it").add_argument("node", choices=PAY_NODES)
    q = add("train", cmd_train, "train the AI Core models and promote them only if they pass the gate")
    q.add_argument("--data", help="folder with the four CSV files; generated if omitted")
    q.add_argument("--work", default="training-work")
    a = p.parse_args(argv)
    try:
        return a.f(a) or 0
    except LabError as e:
        con.print(f"[bold red]Error:[/] {safe(e)}")
        return 2
    except PermissionError as e:
        con.print(f"[bold red]Error:[/] {safe(e.filename or e)} needs root. Try sudo.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
