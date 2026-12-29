"""Published-advisory lookup (OSV) and prioritisation.

OSV is the only outbound network destination in V3, and it is used for
advisory data only. Targets are always loopback (see scope.py).

An advisory hit is *not* a vulnerability of the application. It becomes a
CONFIRMED finding only when an exploit for it fires against the running
target; otherwise it stays SUSPECTED with the reason recorded.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

OSV_QUERY = "https://api.osv.dev/v1/query"

# CVEs we have a tested exploit template for, with the template name.
EXPLOITABLE_CVES = {
    "CVE-2020-14343": "yaml_deser_rce",
    "CVE-2020-1747": "yaml_deser_rce",
    "CVE-2017-18342": "yaml_deser_rce",
}

_SEVERITY_WEIGHT = {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}


def _post(payload: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(OSV_QUERY, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _severity(vuln: dict[str, Any]) -> tuple[float, str]:
    label = ((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if label in _SEVERITY_WEIGHT:
        return _SEVERITY_WEIGHT[label], label
    for item in vuln.get("severity") or []:
        score = item.get("score") or ""
        # CVSS vector: derive a rough weight from AV/AC/PR
        if "CVSS" in score:
            value = 5.0
            if "AV:N" in score:
                value += 2.0
            if "AC:L" in score:
                value += 1.0
            if "PR:N" in score:
                value += 1.0
            return min(value, 10.0), "UNSCORED-VECTOR"
    return 5.0, "UNKNOWN"


def _fixed_versions(vuln: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.append(str(event["fixed"]))
    return sorted(set(fixed))


def query_package(dep: dict[str, Any], timeout: float = 15.0) -> list[dict[str, Any]]:
    payload = {"package": {"name": dep["name"], "ecosystem": dep["ecosystem"]}}
    if dep.get("version"):
        payload["version"] = dep["version"]
    try:
        data = _post(payload, timeout=timeout)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"OSV unreachable: {type(exc).__name__}: {exc}") from exc
    out: list[dict[str, Any]] = []
    for vuln in data.get("vulns") or []:
        weight, label = _severity(vuln)
        aliases = [vuln.get("id", "")] + list(vuln.get("aliases") or [])
        aliases = [a for a in aliases if a]
        template = next((EXPLOITABLE_CVES[a] for a in aliases if a in EXPLOITABLE_CVES), None)
        out.append({
            "id": vuln.get("id", ""),
            "aliases": aliases,
            "cve": [a for a in aliases if a.startswith("CVE-")],
            "summary": (vuln.get("summary") or vuln.get("details") or "")[:300],
            "severity_score": weight,
            "severity_label": label,
            "fixed": _fixed_versions(vuln),
            "exploit_template": template,
            "package": dep["name"],
            "version": dep.get("version", ""),
            "ecosystem": dep["ecosystem"],
        })
    return out


def collect(deps: list[dict[str, Any]], cache_path: str | None = None,
            timeout: float = 15.0) -> dict[str, Any]:
    """Query every pinned dependency, cache the raw answer, and rank."""
    cache: dict[str, Any] = {}
    if cache_path and os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as handle:
                cache = json.load(handle)
        except (OSError, json.JSONDecodeError):
            cache = {}

    results: list[dict[str, Any]] = []
    errors: list[str] = []
    unpinned: list[str] = []
    for dep in deps:
        if not dep.get("version"):
            unpinned.append(f"{dep['ecosystem']}:{dep['name']}")
            continue
        key = f"{dep['ecosystem']}:{dep['name']}@{dep['version']}"
        if key in cache:
            results.extend(cache[key])
            continue
        try:
            vulns = query_package(dep, timeout=timeout)
        except RuntimeError as exc:
            errors.append(f"{key}: {exc}")
            continue
        cache[key] = vulns
        results.extend(vulns)

    if cache_path:
        os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
        with open(cache_path, "w", encoding="utf-8") as handle:
            json.dump(cache, handle, indent=2)

    ranked = rank(results)
    return {
        "advisories": ranked,
        "errors": errors,
        "unpinned": unpinned,
        "queried": len([d for d in deps if d.get("version")]),
        "with_exploit_template": [a for a in ranked if a.get("exploit_template")],
    }


def rank(advisories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Priority = severity, plus a boost for advisories we can actually try."""
    for adv in advisories:
        score = float(adv.get("severity_score") or 0.0)
        if adv.get("exploit_template"):
            score += 2.0
        adv["priority"] = round(score, 2)
    return sorted(advisories, key=lambda a: (-a["priority"], a["id"]))
