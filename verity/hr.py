"""HR: watches how the agents behave, not what they claim.

An agent that repeats the same attempt, claims a result with no evidence, or
sits on one thing forever gets flagged and loses weight in the report. This is
what stops the loop from "getting tired" instead of finishing.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any


def review(attempts: list[dict[str, Any]], stale_seconds: float = 90.0) -> dict[str, Any]:
    per_agent: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"attempts": 0, "confirmed": 0, "errors": 0, "repeats": 0,
                 "claims_without_evidence": 0, "flags": [], "weight": 1.0})
    seen: dict[str, set[str]] = defaultdict(set)

    for attempt in attempts:
        agent = str(attempt.get("agent") or "unknown")
        row = per_agent[agent]
        row["attempts"] += 1
        verdict = attempt.get("verdict")
        kind = str(attempt.get("kind") or "")
        # A fresh full sweep is supposed to re-run the same plan; only a repeat
        # inside the same round means the agent is stuck.
        signature = (f"{attempt.get('round')}|{kind}|"
                     f"{attempt.get('request') or attempt.get('label') or ''}")
        if signature in seen[agent]:
            row["repeats"] += 1
        seen[agent].add(signature)
        if verdict == "CONFIRMED":
            row["confirmed"] += 1
            if not attempt.get("evidence"):
                row["claims_without_evidence"] += 1
        if verdict in ("ERROR", "NOT_TESTABLE"):
            row["errors"] += 1

    for agent, row in per_agent.items():
        penalty = 0.0
        if row["repeats"]:
            row["flags"].append(f"كرر نفس المحاولة {row['repeats']} مرة")
            penalty += min(0.3, 0.05 * row["repeats"])
        if row["claims_without_evidence"]:
            row["flags"].append(f"{row['claims_without_evidence']} نتيجة مؤكدة من غير دليل")
            penalty += min(0.5, 0.2 * row["claims_without_evidence"])
        if row["attempts"] and row["errors"] / row["attempts"] > 0.5:
            row["flags"].append("نسبة الأخطاء عالية - توجيهه محتاج مراجعة")
            penalty += 0.1
        row["weight"] = round(max(0.0, 1.0 - penalty), 2)
    return {"agents": dict(per_agent),
            "note_ar": "التقرير ده عن سلوك الوكلاء مش عن الكود."}
