"""Shared run state for the duel."""
from __future__ import annotations

import itertools
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

from .evidence import EvidenceStore, Finding
from .httpc import Budget, RateLimiter


@dataclass
class RunContext:
    run_id: str
    run_dir: str
    base_url: str
    store: EvidenceStore
    project_dir: str | None = None          # None => black-box agent has no source
    server: Any = None
    limiter: RateLimiter = field(default_factory=RateLimiter)
    budget: Budget = field(default_factory=Budget)
    findings: dict[str, Finding] = field(default_factory=dict)
    attempts: list[dict[str, Any]] = field(default_factory=list)
    advisories: list[dict[str, Any]] = field(default_factory=list)
    canary_dir: str = ""
    started_at: float = field(default_factory=time.time)
    session: Any = None                     # lazy csrf.Session: cookies + tokens
    _counter: Any = field(default_factory=lambda: itertools.count(1))

    def http(self) -> Any:
        """One client for the whole run: the session cookie and the CSRF token
        have to survive between the warm-up GET and every later POST."""
        if self.session is None:
            from .csrf import Session
            self.session = Session(self.base_url, limiter=self.limiter, budget=self.budget)
        return self.session

    def next_attempt_id(self) -> str:
        return f"ATT-{next(self._counter):03d}"

    def add_finding(self, finding: Finding) -> Finding:
        existing = self.findings.get(finding.kind)
        if existing:
            if finding.verdict == "CONFIRMED" and existing.verdict != "CONFIRMED":
                existing.verdict = "CONFIRMED"
            for item in finding.evidence:
                existing.evidence.append(item)
            existing.checks.extend(finding.checks)
            return existing
        self.findings[finding.kind] = finding
        return finding

    def log_attempt(self, record: dict[str, Any]) -> None:
        self.attempts.append(record)
        path = os.path.join(self.run_dir, "attempts.jsonl")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def new_run_dir(root: str, prefix: str = "run") -> tuple[str, str]:
    run_id = time.strftime("%Y%m%d-%H%M%S")
    base = os.path.join(root, "runs", f"{prefix}-{run_id}")
    candidate = base
    suffix = 1
    while os.path.exists(candidate):
        suffix += 1
        candidate = f"{base}-{suffix}"
    os.makedirs(candidate, exist_ok=True)
    return os.path.basename(candidate), candidate
