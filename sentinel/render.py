"""Safe output. Everything that came from a client or a document is data: control characters and markup never take effect."""
from __future__ import annotations

import html
import re

CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def plain(v) -> str:
    """For the terminal: shows control characters as \\x.. instead of sending them."""
    return CONTROL.sub(lambda m: f"\\x{ord(m[0]):02x}", str(v)).replace("\n", " ")


def case_html(c: dict) -> str:
    """A self-contained case report. Scripts and outside requests are forbidden by its own policy, and every value is escaped."""
    e = lambda v: html.escape(plain(v), quote=True)
    row = lambda t: f"<tr><td>{e(t['event_utc'])}</td><td>{e(t['source'])}</td><td>{e(t['text'])}</td><td>{e(t['id'])}</td></tr>"
    extra = "".join(f"<li>{e(x['id'])} {e(x['kind'])}: <code>{e(x['data'])}</code></li>" for x in c["evidence"])
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>{e(c['case_id'])}</title><style>body{{font:15px/1.5 system-ui;max-width:72rem;margin:2rem auto;padding:0 1rem}}td{{border-top:1px solid #ccc;padding:.3rem .6rem;vertical-align:top}}code{{word-break:break-all;font-size:12px}}</style></head>"
            f"<body><h1>{e(c['case_id'])}</h1><h2>Timeline</h2><table>{''.join(row(t) for t in c['timeline'])}</table><h2>Gaps</h2><ul>{''.join(f'<li>{e(g)}</li>' for g in c['gaps']) or '<li>None</li>'}</ul><h2>Records</h2><ul>{extra}</ul></body></html>")
