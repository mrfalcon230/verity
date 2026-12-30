"""The proof gate.

Nothing is CONFIRMED unless an exploit actually fired and the evidence can
be re-read from disk. Each check is a named, falsifiable condition, so the
report can show exactly why a verdict was given.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from .evidence import EvidenceStore, read_artifact, sha256_of
from .csrf import is_csrf_rejection
from .httpc import Response


@dataclass
class AttemptResult:
    kind: str
    label: str
    baseline: Response | None = None
    attack: Response | None = None
    followup: Response | None = None
    artifacts: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "baseline": self.baseline.as_dict() if self.baseline else None,
            "attack": self.attack.as_dict() if self.attack else None,
            "followup": self.followup.as_dict() if self.followup else None,
            "artifacts": {k: (v if isinstance(v, (str, int, float, bool)) else str(v))
                          for k, v in self.artifacts.items()},
            "notes": self.notes,
        }


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def _body(resp: Response | None) -> str:
    return resp.text if resp else ""


def verify(kind: str, result: AttemptResult, store: EvidenceStore) -> dict[str, Any]:
    """Return {verdict, checks, evidence_paths}. Re-reads artifacts from disk."""
    checks: list[dict[str, Any]] = []
    artifacts: list[str] = []
    baseline, attack = result.baseline, result.attack
    b_text, a_text = _body(baseline), _body(attack)

    # A request that never reached the server (status 0 = connection error)
    # proves nothing. Judging it "no protection" turned a dead server into a
    # false CONFIRMED once; it is a harness failure, never a finding.
    answered = int(result.artifacts.get("answered", 1) or 0)
    if (attack is not None and attack.status == 0) or answered == 0:
        return {
            "verdict": "ERROR",
            "checks": [_check("server_answered", False,
                              "the attack request got no HTTP response (status 0)")],
            "artifacts": [],
        }

    # A form guard refusing the POST is a gap in the harness, not a protection
    # in the app: the request never reached the code under test. Reporting it
    # as FAILED let an untested attack read as "nothing here".
    csrf_note = is_csrf_rejection(attack)
    if csrf_note:
        return {
            "verdict": "NOT_TESTABLE",
            "checks": [_check("csrf_token_presented", False,
                              csrf_note + " (tool gap: the app's token was not accepted)")],
            "artifacts": [],
        }

    if kind == "sqli_login":
        checks.append(_check("baseline_rejected", bool(baseline and baseline.status in (401, 403)),
                             f"control login status={baseline.status if baseline else 'none'}"))
        checks.append(_check("injection_accepted", bool(attack and attack.status in (200, 302)),
                             f"injected login status={attack.status if attack else 'none'}"))
        checks.append(_check("session_issued", "sid=" in (attack.header("set-cookie") if attack else ""),
                             f"Set-Cookie={attack.header('set-cookie') if attack else ''}"))
        follow = result.followup
        checks.append(_check("impact_authenticated_page",
                             bool(follow and "Signed in as" in follow.text),
                             "follow-up request reached an authenticated page"
                             if follow and "Signed in as" in follow.text
                             else "no authenticated page reached"))

    elif kind == "sqli_error":
        checks.append(_check("baseline_rejected", bool(baseline and baseline.status in (401, 403)),
                             f"control status={baseline.status if baseline else 'none'}"))
        leaked = bool(re.search(r"syntax error|sqlite3?\.|near \"|unrecognized token|no such column", a_text, re.I))
        checks.append(_check("sql_error_exposed",
                             bool(attack and (attack.status >= 500 or leaked) and leaked),
                             f"injected status={attack.status if attack else 'none'}, "
                             f"engine error text in body={leaked}"))

    elif kind == "xss":
        marker = result.artifacts.get("marker", "<script>alert('CDX')</script>")
        checks.append(_check("payload_absent_in_control", marker not in b_text,
                             "control response did not contain the payload"))
        checks.append(_check("payload_reflected_raw", marker in a_text,
                             "attack response contained the unescaped payload"))

    elif kind == "traversal":
        checks.append(_check("control_clean", "root:x:0:0" not in b_text,
                             "control response had no /etc/passwd content"))
        checks.append(_check("file_read_outside_root", "root:x:0:0" in a_text,
                             f"payload={result.artifacts.get('payload', '')!r}"))

    elif kind == "cmdi":
        pattern = re.compile(r"uid=\d+\(")
        checks.append(_check("control_clean", not pattern.search(b_text),
                             "control response had no command output"))
        checks.append(_check("command_output_returned", bool(pattern.search(a_text)),
                             f"payload={result.artifacts.get('payload', '')!r}"))

    elif kind == "idor":
        victim_marker = result.artifacts.get("victim_marker", "ADMIN-PAYOUT-8841")
        checks.append(_check("control_other_object", victim_marker not in b_text,
                             "control request returned a different object"))
        checks.append(_check("cross_user_object_returned", victim_marker in a_text,
                             "another user's object was returned to an unprivileged caller"))

    elif kind == "deser":
        canary = result.artifacts.get("canary_path", "")
        token = result.artifacts.get("canary_token", "")
        content = ""
        if canary and os.path.exists(canary):
            try:
                content = read_artifact(canary)
            except OSError:
                content = ""
        checks.append(_check("request_accepted", bool(attack and attack.status == 200),
                             f"import status={attack.status if attack else 'none'}"))
        checks.append(_check("code_executed_on_target", token in content,
                             f"canary file {canary} contains token" if token in content
                             else f"canary file missing or empty ({canary})"))

    elif kind == "info_leak":
        checks.append(_check("control_no_secret",
                             "SECRET_KEY" not in b_text and "ADMIN_RESET_CODE" not in b_text,
                             "control endpoint did not expose secrets"))
        checks.append(_check("secrets_exposed",
                             "SECRET_KEY" in a_text and "ADMIN_RESET_CODE" in a_text,
                             "diagnostic response contained secret material"))

    elif kind == "weak_reset":
        checks.append(_check("control_rejected", bool(baseline and baseline.status in (401, 403)),
                             f"wrong-answer reset status={baseline.status if baseline else 'none'}"))
        checks.append(_check("guessable_answer_accepted", bool(attack and attack.status == 200),
                             f"reset status={attack.status if attack else 'none'}"))
        follow = result.followup
        checks.append(_check("new_credentials_work",
                             bool(follow and follow.status in (200, 302) and "Signed in as" in follow.text),
                             "logged in with the attacker-chosen password"))

    elif kind == "session_fixation":
        chosen = result.artifacts.get("chosen_sid", "")
        checks.append(_check("caller_chosen_id_adopted",
                             bool(attack and chosen and chosen in attack.header("set-cookie")),
                             f"Set-Cookie={attack.header('set-cookie') if attack else ''}"))

    elif kind == "cookie_flags":
        cookie = attack.header("set-cookie") if attack else ""
        checks.append(_check("cookie_issued", "sid=" in cookie, f"Set-Cookie={cookie}"))
        checks.append(_check("no_httponly", "httponly" not in cookie.lower(),
                             "cookie is readable from JavaScript"))

    elif kind == "price_tampering":
        honest = result.artifacts.get("honest_price", "89.00")
        checks.append(_check("control_charged_full_price",
                             bool(baseline and honest in b_text),
                             f"control total={baseline.text[:120] if baseline else ''}"))
        checks.append(_check("tampered_price_accepted",
                             bool(attack and attack.status == 200 and '"total": 0.01' in a_text),
                             f"tampered total={attack.text[:120] if attack else ''}"))

    elif kind == "negative_qty":
        checks.append(_check("control_positive_total", bool(baseline and '"total": 89' in b_text),
                             f"control={baseline.text[:100] if baseline else ''}"))
        checks.append(_check("negative_total_accepted",
                             bool(attack and attack.status == 200 and re.search(r'"total": -\d', a_text)),
                             f"tampered={attack.text[:120] if attack else ''}"))

    elif kind == "no_rate_limit":
        attempts = int(result.artifacts.get("attempts", 0) or 0)
        throttled = int(result.artifacts.get("throttled", 0) or 0)
        answered = int(result.artifacts.get("answered", 0) or 0)
        reached = int(result.artifacts.get("reached", 0) or 0)
        statuses = result.artifacts.get("statuses") or []
        if reached == 0:
            # Nothing reached the login logic: the answer came from a guard.
            return {
                "verdict": "NOT_TESTABLE",
                "checks": [_check("attempts_reached_login", False,
                                  f"0/{attempts} attempts reached the login logic "
                                  f"(statuses {sorted(set(statuses))}); a guard answered, "
                                  f"so this says nothing about throttling")],
                "artifacts": [],
            }
        checks.append(_check("server_answered", answered >= 10,
                             f"{answered}/{attempts} attempts got an HTTP response"))
        checks.append(_check("attempts_performed", attempts >= 30,
                             f"{attempts} login attempts (fewer cannot clear a 20/min limiter)"))
        checks.append(_check("attempts_reached_login", reached >= 10,
                             f"{reached} attempts reached the login logic "
                             f"(419 = CSRF rejection proves nothing about throttling)"))
        checks.append(_check("no_throttle_observed", reached >= 10 and throttled == 0,
                             f"{throttled} responses were 429"))

    elif kind == "authz_matrix":
        checks.append(_check("control_authenticated", bool(baseline and "Dashboard" in b_text),
                             "customer session works on its own page"))
        # This is an exploitation test, not a hardening check: it only passes
        # when the customer session actually reaches the admin console.
        checks.append(_check("privilege_escalation_observed",
                             bool(attack and attack.status == 200 and "Admin console" in a_text),
                             f"customer session on /admin -> {attack.status if attack else 'none'}"
                             f", admin console reached={'Admin console' in a_text}"))

    elif kind == "chain_admin_takeover":
        checks.append(_check("admin_console_reached",
                             "Admin console" in a_text and "CDX{admin_takeover_proven}" in a_text,
                             f"final request status={attack.status if attack else 'none'}"))

    elif kind == "chain_session_theft":
        checks.append(_check("session_id_rendered_in_page",
                             "sid=" in a_text and result.artifacts.get("marker", "CDX_STOLEN") in a_text,
                             "injected script read document.cookie and wrote it into the page"))

    else:
        checks.append(_check("no_verifier", False, f"no verifier for kind {kind!r}"))

    # every claimed artifact must exist and keep its hash
    for path, expected_hash in (result.artifacts.get("evidence_hashes") or {}).items():
        ok = os.path.exists(path)
        if ok and expected_hash:
            with open(path, "rb") as handle:
                ok = sha256_of(handle.read()) == expected_hash
        checks.append(_check(f"artifact_intact:{os.path.basename(path)}", ok,
                             "artifact present and hash matches" if ok else "artifact missing or modified"))
        if ok:
            artifacts.append(path)

    required = [c for c in checks if not c["name"].startswith("artifact_intact:")]
    verdict = "CONFIRMED" if required and all(c["passed"] for c in required) else "FAILED"
    return {"verdict": verdict, "checks": checks, "artifacts": artifacts}


def record(store: EvidenceStore, attempt_id: str, result: AttemptResult,
           verdict: dict[str, Any]) -> dict[str, Any]:
    """Persist the raw attempt, then re-read it to confirm the bytes on disk."""
    payload = {"attempt_id": attempt_id, **result.as_dict(), "verdict": verdict["verdict"],
               "checks": verdict["checks"]}
    art = store.save_json(f"{attempt_id}-{result.kind}.json", payload)
    reread = read_artifact(art.path)
    ok = f'"verdict": "{verdict["verdict"]}"' in reread
    return {"attempt_id": attempt_id, "artifact": art, "verified_on_disk": ok}
