"""Release gate and verified backups: nothing is promoted or restored unless its hashes and hybrid signature check out."""
from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import shutil
import sqlite3
from pathlib import Path

from forensics import canonical

from .pqc import SigningKey, verify

BUILDERS, BLOCKED = {"lab-builder"}, {"critical", "high"}


def package_digest(name: str, root: Path | None = None) -> str:
    """One hash over every file of an installed package; root points at a copy of its site-packages folder."""
    d, h = md.distribution(name), hashlib.sha256()
    for f in sorted(d.files, key=str):
        p = (root / f) if root else Path(d.locate_file(f))
        if p.is_file() and p.suffix != ".pyc" and ".." not in f.parts:
            h.update(f"{f}\0{hashlib.sha256(p.read_bytes()).hexdigest()}\n".encode())
    return h.hexdigest()


def admit(bundle: dict, release_key: dict, observed_image: str | None = None, scan: dict | None = None, packages: dict | None = None) -> list[str]:
    """-> reasons to refuse this release; empty means admitted."""
    m, why = bundle.get("manifest") or {}, []
    if not verify(release_key, "release", canonical(m), bundle.get("sig")):
        why.append("the release is not signed by the release authority")
    if m.get("built_by") not in BUILDERS:
        why.append("the build did not come from an approved builder")
    if observed_image is not None and observed_image != m.get("image_digest"):
        why.append("the files differ from the signed release")
    for name, (want, got) in (packages or {}).items():
        if want != got:
            why.append(f"package {name} differs from its pinned hash")
    for f in (scan or {}).get("findings", []):
        if f["severity"].lower() in BLOCKED and not f.get("exception"):
            why.append(f"{f['package']} has an open {f['severity']} vulnerability")
    return why


def backup(db: Path, dest: Path, key: SigningKey) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    src, out = sqlite3.connect(f"file:{db}?mode=ro", uri=True), sqlite3.connect(dest / "ledger.db")
    with out:
        src.backup(out)
    src.close(), out.close()
    m = {"file": "ledger.db", "sha256": hashlib.sha256((dest / "ledger.db").read_bytes()).hexdigest()}
    (dest / "backup.json").write_text(json.dumps({"manifest": m, "sig": key.sign("backup", canonical(m))}))
    return dest


def restore(src: Path, dest: Path, public: dict) -> list[str]:
    """Copies a backup into place only if it verifies. -> problems; empty means restored."""
    try:
        b = json.loads((src / "backup.json").read_text())
        if not verify(public, "backup", canonical(b["manifest"]), b["sig"]):
            return ["the backup manifest is not signed by the deployer"]
        if hashlib.sha256((src / "ledger.db").read_bytes()).hexdigest() != b["manifest"]["sha256"]:
            return ["the backup file does not match its signed hash"]
    except (OSError, ValueError, KeyError) as e:
        return [f"the backup could not be read ({type(e).__name__})"]
    shutil.copy2(src / "ledger.db", dest)
    return []
