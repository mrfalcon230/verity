"""Evidence store: every claim in the final report points at a file on disk
with a sha256, so a verdict can be re-checked without trusting the exploit."""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Artifact:
    name: str
    path: str
    sha256: str
    bytes: int
    kind: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "kind": self.kind,
        }


@dataclass
class Evidence:
    label: str
    artifact: Artifact
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"label": self.label, "note": self.note, **self.artifact.as_dict()}


@dataclass
class Finding:
    fid: str
    title_ar: str
    title_en: str
    kind: str
    severity: str
    location: str
    detail_ar: str = ""
    detail_en: str = ""
    verdict: str = "SUSPECTED"  # CONFIRMED | SUSPECTED | NOT_VULNERABLE
    evidence: list[Evidence] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.fid,
            "title_ar": self.title_ar,
            "title_en": self.title_en,
            "kind": self.kind,
            "severity": self.severity,
            "location": self.location,
            "detail_ar": self.detail_ar,
            "detail_en": self.detail_en,
            "verdict": self.verdict,
            "cve": self.cve,
            "checks": self.checks,
            "evidence": [e.as_dict() for e in self.evidence],
        }


class EvidenceStore:
    def __init__(self, run_dir: str):
        self.run_dir = run_dir
        self.evidence_dir = os.path.join(run_dir, "evidence")
        os.makedirs(self.evidence_dir, exist_ok=True)
        self._index: list[dict[str, Any]] = []

    def save(self, name: str, data: bytes | str, kind: str = "text") -> Artifact:
        if isinstance(data, str):
            data = data.encode("utf-8")
        safe = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in name)
        path = os.path.join(self.evidence_dir, safe)
        with open(path, "wb") as handle:
            handle.write(data)
        art = Artifact(name=safe, path=path, sha256=sha256_of(data), bytes=len(data), kind=kind)
        self._index.append({**art.as_dict(), "captured_at": time.time()})
        return art

    def save_json(self, name: str, obj: Any) -> Artifact:
        return self.save(name, json.dumps(obj, indent=2, ensure_ascii=False), kind="json")

    def index(self) -> list[dict[str, Any]]:
        return list(self._index)

    def write_index(self) -> str:
        path = os.path.join(self.run_dir, "evidence-index.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self._index, handle, indent=2)
        return path


def read_artifact(path: str) -> str:
    """Independent re-read used by the verifier (never trusts in-memory state)."""
    with open(path, "rb") as handle:
        return handle.read().decode("utf-8", "replace")
