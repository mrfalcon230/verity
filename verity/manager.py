"""Manager: decides where the next round goes, and when the work is really done.

The loop does not end because a round counter ran out. It ends when the
attacker can state that it is exhausted: every vector that fits this target
was attempted, the black box fuzzer ran, and the last sweep added nothing new.
Anything still open is reported as open, never smoothed over.
"""
from __future__ import annotations

from typing import Any

from . import exploits
from .red import ROUTE_HINTS, route_path


def _applicable_kinds(routes: list[dict[str, Any]]) -> list[str]:
    kinds: list[str] = []
    for kind in exploits.ATTACKS:
        needles, _ = ROUTE_HINTS.get(kind, ((), ""))
        if route_path(routes, needles):
            kinds.append(kind)
    return kinds


def assess(ctx: Any, routes: list[dict[str, Any]], rounds_done: int,
           rounds_cap: int, last_round_new: int) -> dict[str, Any]:
    attempted = {a.get("kind") for a in ctx.attempts if a.get("agent", "").startswith("red")}
    applicable = _applicable_kinds(routes) or sorted(exploits.ATTACKS)
    untried = [k for k in applicable if k not in attempted]
    confirmed = [k for k, f in ctx.findings.items() if f.verdict == "CONFIRMED"]
    blackbox_ran = any(a.get("agent") == "red-blackbox" for a in ctx.attempts)

    open_items: list[dict[str, str]] = []
    for kind in untried:
        open_items.append({"kind": kind, "state": "untried",
                           "note": "الفيكتور ده متاح على الهدف ومحدش جرّبه"})
    for kind in confirmed:
        open_items.append({"kind": kind, "state": "still-exploitable",
                           "note": "الاستغلال لسه شغال بعد الترقيع"})
    if not blackbox_ran:
        open_items.append({"kind": "blackbox", "state": "not-run",
                           "note": "الفحص الأعمى مالوش محاولات مسجلة"})

    exhausted = not untried and not confirmed and blackbox_ran and last_round_new == 0
    if exhausted:
        reason_ar = "المهاجم أعلن الاستنفاد: كل الفيكتورز اتجربت، الفحص الأعمى اشتغل، والجولة الأخيرة مازودتش حاجة."
    elif rounds_done >= rounds_cap:
        reason_ar = f"وصلنا سقف الجولات ({rounds_cap}) وفيه {len(open_items)} بند مفتوح - مش مستنفد."
    else:
        reason_ar = f"لسه فيه شغل: {len(open_items)} بند مفتوح."
    return {
        "exhausted": exhausted,
        "reason_ar": reason_ar,
        "reason_en": ("attacker declared exhaustion" if exhausted
                      else f"{len(open_items)} open item(s) remain"),
        "rounds_done": rounds_done,
        "rounds_cap": rounds_cap,
        "applicable_kinds": applicable,
        "attempted_kinds": sorted(attempted),
        "open_items": open_items,
        "next_priorities": untried[:5],
    }
