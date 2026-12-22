"""Trains the AI Core's models and decides whether the result may be released.

A model is promoted only if its dataset is the approved one, byte for byte, and it is not worse than the model it replaces.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from . import ROOT

CORE = ROOT / "vajra_core"
FILES = ("accounts.csv", "requests.csv", "receipts.csv", "labels.csv")
LINEAGE = CORE / "dataset" / "lineage.json"
TOLERANCE = 0.02


def digest(data: Path) -> dict:
    out = {f: hashlib.sha256((data / f).read_bytes()).hexdigest() for f in FILES}
    return {"files": out, "sha256": hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()}


def generate(out: Path, *args):
    subprocess.run([sys.executable, str(CORE / "dataset/generate.py"), "--out", str(out), *map(str, args)], check=True, capture_output=True, text=True)


def fit(data: Path, out: Path, quick=False, show=False) -> dict:
    r = subprocess.run([sys.executable, str(CORE / "train_model.py"), "--data", str(data), "--out", str(out), *(["--quick"] if quick else [])], cwd=CORE, text=True, capture_output=not show)
    if r.returncode:
        raise RuntimeError((r.stderr or "training failed")[-400:])
    return json.loads(out.with_name("training_report.json").read_text())


def gate(lineage: dict, approved: str | None, new: dict, current: dict) -> list[str]:
    """-> reasons to refuse promotion; empty means it may be promoted."""
    why = []
    if approved and lineage["sha256"] != approved:
        why.append("the training data is not the approved dataset")
    if new["val"]["pr_auc"] < current["val"]["pr_auc"] - TOLERANCE:
        why.append(f"validation PR-AUC fell from {current['val']['pr_auc']} to {new['val']['pr_auc']}")
    return why


def train(data: Path | None, work: Path, say=print) -> dict:
    """The full pipeline behind `vajra train`. The approved model is replaced only if the gate passes."""
    work.mkdir(parents=True, exist_ok=True)
    if data is None:
        data = work / "dataset"
        if not (data / "labels.csv").exists():
            say("Generating the synthetic dataset (about 373,000 payments)")
            generate(data)
    lin = digest(data)
    approved = json.loads(LINEAGE.read_text())["sha256"] if LINEAGE.exists() else None
    new = fit(data, work / "model_bundle.joblib", show=True)
    current = json.loads((CORE / "training_report.json").read_text())
    why = gate(lin, approved, new, current)
    if not why:
        version = str(int(current.get("version", "1")) + 1)
        (CORE / "training_report.json").write_text(json.dumps({**new, "version": version, "dataset_sha256": lin["sha256"]}, indent=1))
        (CORE / "model_bundle.joblib").write_bytes((work / "model_bundle.joblib").read_bytes())
        if not approved:
            LINEAGE.write_text(json.dumps(lin, indent=1))
    return {"promoted": not why, "why": why, "val_pr_auc": new["val"]["pr_auc"], "test_pr_auc": new["test"]["pr_auc"], "dataset_sha256": lin["sha256"]}
