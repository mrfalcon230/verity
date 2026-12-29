#!/usr/bin/env python3
"""Self-test: prove the engine works on two different stacks.

Runs the attacks against both labs, then patches one of them and demands a
failed re-attack. Prints a verdict table; exits non-zero if anything that
should be confirmed is not.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verity import exploits, patches, runner, sandbox  # noqa: E402
from verity.context import RunContext, new_run_dir  # noqa: E402
from verity.evidence import EvidenceStore  # noqa: E402
from verity.scope import free_port  # noqa: E402
from verity.verify import verify  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PLANS = {
    "python": [
        ("sqli_login", {}), ("xss", {}), ("traversal", {}), ("cmdi", {}),
        ("idor", {}), ("deser", {}), ("info_leak", {}), ("weak_reset", {}),
        ("session_fixation", {}), ("cookie_flags", {}),
        ("price_tampering", {}), ("negative_qty", {}), ("no_rate_limit", {}),
        ("authz_matrix", {}),
    ],
    "node": [
        ("sqli_login", {}), ("xss", {}), ("traversal", {}), ("cmdi", {}),
        ("idor", {}), ("deser", {}), ("info_leak", {}), ("weak_reset", {}),
        ("session_fixation", {}), ("cookie_flags", {}),
        ("price_tampering", {}), ("negative_qty", {}),
    ],
}


def run_target(target_dir: str, stack: str, expect_confirmed: list[str]) -> dict:
    port = free_port()
    workdir = tempfile.mkdtemp(prefix=f"cdx-selftest-{stack}-")
    project = os.path.join(workdir, "target")
    shutil.copytree(target_dir, project,
                    ignore=shutil.ignore_patterns("*.db", "target.log", "__pycache__"),
                    dirs_exist_ok=True)
    vendor = os.path.join(target_dir, "vendor")
    if os.path.isdir(vendor):
        shutil.copytree(vendor, os.path.join(project, "vendor"), dirs_exist_ok=True)

    handle, info = runner.start(project, port, os.path.join(workdir, "target.log"))
    if not handle:
        return {"stack": stack, "error": info}

    run_id, run_dir = new_run_dir(ROOT, prefix=f"selftest-{stack}")
    ctx = RunContext(run_id=run_id, run_dir=run_dir, base_url=f"http://127.0.0.1:{port}",
                     store=EvidenceStore(run_dir), project_dir=project,
                     server=handle, canary_dir=os.path.join(run_dir, "canary"))
    os.makedirs(ctx.canary_dir, exist_ok=True)

    rows = []
    confirmed = []
    for kind, kwargs in PLANS[stack]:
        attempt_id = ctx.next_attempt_id()
        try:
            results = exploits.ATTACKS[kind](ctx, attempt_id, **kwargs)
        except Exception as exc:  # noqa: BLE001
            rows.append((kind, "ERROR", f"{type(exc).__name__}: {exc}"))
            continue
        verdict = "FAILED"
        for result in results:
            outcome = verify(kind, result, ctx.store)
            if outcome["verdict"] == "CONFIRMED":
                verdict = "CONFIRMED"
        rows.append((kind, verdict, ""))
        if verdict == "CONFIRMED":
            confirmed.append(kind)

    # patch and demand a failed re-attack
    patch_set = patches.select(stack)
    source_file = patches.find_source_file(project)
    patched = {}
    if source_file:
        original = open(source_file, encoding="utf-8").read()
        wanted = [patch_set[k] for k in confirmed if k in patch_set]
        if wanted:
            new_text, _ = patches.apply(wanted, original)
            if new_text != original:
                open(source_file, "w", encoding="utf-8").write(new_text)
                cmd = ([sandbox.python_exe(project), "-m", "py_compile", source_file]
                       if source_file.endswith(".py") else ["node", "--check", source_file])
                compiled = sandbox.run(cmd, timeout=30)["ok"]
                if compiled:
                    handle.stop()
                    new_handle, _ = runner.start(project, port, os.path.join(workdir, "target.log"))
                    if new_handle:
                        ctx.server = new_handle
                        exploits.set_fresh(True)
                        for kind in confirmed:
                            if kind not in patch_set:
                                continue
                            attempt_id = ctx.next_attempt_id()
                            try:
                                results = exploits.ATTACKS[kind](ctx, attempt_id)
                            except Exception as exc:  # noqa: BLE001
                                patched[kind] = f"ERROR {type(exc).__name__}"
                                continue
                            still = any(verify(kind, r, ctx.store)["verdict"] == "CONFIRMED"
                                        for r in results)
                            patched[kind] = "STILL_EXPLOITABLE" if still else "PATCHED"
                        exploits.set_fresh(False)
                else:
                    patched["_compile"] = "FAILED"

    if ctx.server is not None:
        ctx.server.stop()

    missing = [kind for kind in expect_confirmed if kind not in confirmed]
    failed_patches = [k for k, v in patched.items() if v not in ("PATCHED",)]
    return {
        "stack": stack, "run_dir": run_dir, "rows": rows,
        "confirmed": confirmed, "patched": patched,
        "missing_expected": missing, "failed_patches": failed_patches,
        "ok": not missing and not failed_patches,
    }


def main() -> int:
    results = [
        run_target(os.path.join(ROOT, "targets/lab"), "python",
                   ["sqli_login", "xss", "traversal", "cmdi", "idor", "deser",
                    "info_leak", "weak_reset", "price_tampering", "negative_qty"]),
        run_target(os.path.join(ROOT, "targets/node-api"), "node",
                   ["sqli_login", "xss", "traversal", "cmdi", "idor", "deser",
                    "info_leak", "weak_reset", "price_tampering"]),
    ]
    ok = True
    for result in results:
        print(f"\n=== {result['stack']} ===")
        if result.get("error"):
            print("  start failed:", result["error"])
            ok = False
            continue
        for kind, verdict, note in result["rows"]:
            print(f"  {kind:18} {verdict:10} {note}")
        print("  patches:", result["patched"])
        if result["missing_expected"]:
            print("  MISSING:", result["missing_expected"])
        if result["failed_patches"]:
            print("  PATCH FAILURES:", result["failed_patches"])
        ok = ok and result["ok"]
    print("\nSELFTEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
