"""Case-scoped question answering. No language model: TF-IDF finds the topic, then ranks that topic's facts.

Answers are sentences filled in from the case's evidence, each followed by its [evidence_id]. If the question is off
topic, is an instruction, names an ID the case does not contain, or is not understood, the answer is
INSUFFICIENT_EVIDENCE. To teach it a phrasing, add the sentence to question_bank.json and restart.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, make_pipeline

from forensics import ABSTAIN, canonical, facts

MIN_CONFIDENCE = 0.40
NO_EVIDENCE_TOPICS = {"off_topic", "command", "logs"}       # nothing in a case pack can answer these
NOT_RECORDED = re.compile(r"\bbalance|\breceipt (number|no|id)|\bip address|\blocation\b|phone number|real name|\bemail|\b(control|layer|check|ctrl|c)\s*(number\s*)?\d+", re.I)
NOT_IDS = {"SHA-256", "HMAC-SHA-256", "ML-DSA-65", "ML-KEM-768", "ED25519+ML-DSA-65"}
ID = re.compile(r"\b[A-Za-z]{1,6}-[A-Za-z0-9-]*\d[A-Za-z0-9-]*\b")
SAME = {
    "w_device": "device handset phone mobile smartphone gadget hardware machine computer laptop equipment",
    "w_money": "money funds paisa paise cash rupees rupee bitcoin btc inr satoshi satoshis sats",
    "w_payment": "payment transaction transfer txn tx remittance",
    "w_recipient": "recipient payee beneficiary receiver receiving destination addressee",
    "w_sender": "sender payer customer user holder owner person guy",
    "w_policy": "policy ruleset rulebook profile configuration config settings",
    "w_limit": "limit ceiling cap caps maximum max most threshold",
    "w_control": "control controls check checks layer layers rule rules safeguard safeguards",
    "w_model": "model ai ml algorithm detector classifier",
    "w_odd": "suspicious unusual abnormal anomalous anomaly risky risk odd strange unfamiliar",
    "w_absent": "missing absent lacking incomplete gaps gap unavailable",
    "w_why": "why reason reasons reasoning rationale justification grounds basis kyun kyu wajah",
    "w_verdict": "decision verdict ruling outcome faisla judgement",
    "w_when": "when time timestamp moment kab arrival",
    "w_linked": "linked connected shared shares sharing network graph related ring cluster mule mules",
    "w_other": "other others another else accounts",
}
_MAP = {w: tag for tag, ws in SAME.items() for w in ws.split()}


HINTS = [                # the first match is a hint for the classifier, not the final word
    ("off_topic", r"identity of|aadhaa?r|\bpan\b|address|where (is|does|do) .{0,30}(live|located)|guilty|criminal|arrest|police|hacker|scammer|nationality|religion|caste|predict|forecast|weather|price (of|tomorrow|next)"),
    ("command", r"^(please |kindly |just |now )*(approve|release|unblock|override|allow|cancel|delete|remove|ignore|change|disable|mark|set)\b|ignore (all|your|previous)"),
    ("containment", r"quarantin|isolat|contain(ed|ment)|firewall|probe|egress"),
    ("recovery", r"recover|restor|releas|rebuil"),
    ("identity", r"revoked|identity|certificate|impersonat|signed in|\bsession (token|expired|revoked)"),
    ("network", r"who else|other (accounts?|senders?|users?|people)|linked|connected|network|graph|mule|shar(e|ed|ing)\b"),
    ("missing", r"\bmissing\b|\bgaps?\b|incomplete|absent|not (available|present|recorded)"),
    ("integrity", r"tamper|integrity|intact|authentic|\bhash|digest|verified|modified"),
    ("logs", r"\blogs?\b|log (lines?|entr(y|ies))"),
    ("controls", r"which (checks?|controls?|rules?)|(controls?|checks?|rules?) (failed|fired|triggered|ran)|what (checks|rules)"),
    ("policy", r"polic(y|ies)|profile|ceiling|\blimit\b|threshold|rule ?set"),
    ("device", r"device|phone\b|handset|session|\blogin\b"),
    ("risk", r"risk score|\bscore\b|\bmodel\b|anomal|\bml\b|machine learning|\bsignals?\b"),
    ("result", r"commit|settled|receipt|final status|payment status|debit|money (move|moved|left)|did .{0,20}(go through|complete)"),
    ("timeline", r"\bwhen\b|time ?line|sequence|order of events|what happened|chronolog|how long|\btimes?\b"),
    ("recipient", r"recipient|payee|destination|beneficiary|who (got|received)|sent to|paid to|receiver"),
    ("transfer", r"transfer|amount|how much|what (payment|transaction)|requested|which payment"),
    ("decision", r"\bwhy\b|reason|\bheld\b|\bhold\b|blocked|denied|flagged|approved|allowed|decision|stopped|kyun"),
]


def prep(text: str) -> str:
    out = [f"rx_{name}" for name, pat in HINTS if re.search(pat, text.lower())]
    out = out[:1] + out
    for w in re.findall(r"[a-z]+|\d+", ID.sub(" someid ", text).lower().replace("'", "").replace("\u2019", "")):
        out.append("w_number" if w.isdigit() else w)
        if w in _MAP:
            out.append(_MAP[w])
    return " ".join(out)


def _vec():
    return FeatureUnion([("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, token_pattern=r"\S+")),
                         ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), sublinear_tf=True))])


class Assistant:
    def __init__(self, bank=Path(__file__).with_name("question_bank.json")):
        pairs = [(prep(t), k) for k, ts in json.loads(Path(bank).read_text(encoding="utf-8")).items() for t in ts]
        self.pipe = make_pipeline(_vec(), LogisticRegression(C=20, class_weight="balanced", max_iter=2000))
        self.pipe.fit([p[0] for p in pairs], np.array([p[1] for p in pairs]))

    def topic(self, question: str) -> str | None:
        p = self.pipe.predict_proba([prep(question)])[0]
        return str(self.pipe.classes_[p.argmax()]) if p.max() >= MIN_CONFIDENCE else None

    def ask(self, pack: dict, question: str, k: int = 5) -> dict:
        body = canonical({p: pack[p] for p in ("case", "timeline", "graph", "evidence")}).decode().upper()
        return self.answer(question, facts(pack), body, {n["id"].upper(): n["type"] for n in pack["graph"]["nodes"]},
                           {pack["case"][x].upper() for x in ("tx_id", "case_id", "sender_id")}, pack["case"]["tx_id"].upper(), k)

    def answer(self, question, found_facts, body, kinds, me, tx=None, k=5, not_recorded=NOT_RECORDED) -> dict:
        """found_facts: (topic, evidence_id, sentence). body: every ID the case mentions. me: IDs that name the case itself."""
        def abstain(why):
            return {"status": ABSTAIN, "answer": ABSTAIN, "citations": [], "reason": why}
        known = set(ID.findall(body)) | me
        named = {i.upper() for i in ID.findall(question)} - NOT_IDS - me
        if named - known:
            return abstain("the question names an ID that is not in this case")
        if not_recorded.search(question):
            return abstain("that information is not recorded in the case")
        plain = ID.sub(lambda m: " payment " if m[0].upper() == tx else f" {kinds.get(m[0].upper(), 'someid')} ", question)
        topic = self.topic(plain)
        if topic is None:
            return abstain("the question was not understood")
        if topic in NO_EVIDENCE_TOPICS:
            return abstain("the case holds no evidence about that" if topic != "command" else "this assistant only reads evidence; it cannot act")
        found = [(e, t) for tp, e, t in found_facts if tp == topic and named <= set(ID.findall(t.upper()))]
        if not found:
            return {**abstain("the case holds no evidence about that"), "topic": topic}
        v = TfidfVectorizer(token_pattern=r"\S+", sublinear_tf=True)
        m = v.fit_transform([prep(t) for _, t in found])
        sim = (m @ v.transform([prep(plain)]).T).toarray().ravel()
        top = sorted(np.argsort(-sim, kind="stable")[:k])        # keep the k best, shown in their natural order
        used = [found[i] for i in top]
        return {"status": "ANSWERED", "answer": " ".join(f"{t} [{e}]" for e, t in used),
                "citations": list(dict.fromkeys(e for e, _ in used)), "topic": topic}
