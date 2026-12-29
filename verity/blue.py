"""Blue team: patch the target, restart it, and demand a failed re-attack."""
from __future__ import annotations

import os
import shutil
import time
from typing import Any

from . import patches, runner, sandbox
from .context import RunContext
from .exploits import ATTACKS, SEVERITY, TITLES, set_fresh
from .verify import verify


def _restart(ctx: RunContext) -> dict[str, Any]:
    """Restart on a *new* port.

    Reusing the old port raced with the old process still holding it, which
    made a good patch look ineffective: the re-attack hit the old code. A
    fresh port removes that whole class of false verdicts.
    """
    from .scope import free_port

    if ctx.server is not None:
        ctx.server.stop()
        ctx.server = None
    port = free_port()
    handle, info = runner.start(ctx.project_dir or ".", port,
                                os.path.join(ctx.run_dir, "target.log"))
    if handle:
        ctx.server = handle
        ctx.base_url = f"http://127.0.0.1:{port}"
        info["new_base_url"] = ctx.base_url
    else:
        info["restart_failed"] = True
    return info


def patch_round(ctx: RunContext, round_no: int) -> dict[str, Any]:
    """Apply patches for every confirmed finding, then re-attack each one."""
    stack = runner.detect_entry(ctx.project_dir or ".").get("stack", "python")
    patch_set = patches.select(stack)
    kinds = [kind for kind, finding in ctx.findings.items()
             if finding.verdict == "CONFIRMED" and kind in patch_set]
    kinds = list(dict.fromkeys(kinds))
    if not kinds or not ctx.project_dir:
        return {"round": round_no, "patched": [], "note": "nothing to patch"}

    source_file = patches.find_source_file(ctx.project_dir)
    if not source_file:
        return {"round": round_no, "patched": [], "note": "source entry file not found"}

    with open(source_file, "r", encoding="utf-8") as handle:
        original = handle.read()

    patch_list = [patch_set[kind] for kind in kinds]
    new_text, edit_report = patches.apply(patch_list, original)
    record: dict[str, Any] = {
        "round": round_no,
        "stack": stack,
        "file": os.path.relpath(source_file, ctx.project_dir),
        "edits": edit_report,
        "compiled": False,
        "restart": {},
        "verification": [],
        "changed": new_text != original,
    }
    if new_text == original:
        record["note"] = "no edit matched the current source"
        return record

    record["before_text"] = original
    record["after_text"] = new_text
    backup = source_file + f".bak-round{round_no}"
    shutil.copyfile(source_file, backup)
    with open(source_file, "w", encoding="utf-8") as handle:
        handle.write(new_text)

    if source_file.endswith(".py"):
        compile_cmd = [sandbox.python_exe(ctx.project_dir), "-m", "py_compile", source_file]
    elif source_file.endswith(".php"):
        php = shutil.which("php") or "php"
        compile_cmd = [php, "-l", source_file]
    else:
        compile_cmd = ["node", "--check", source_file]
    compile_result = sandbox.run(compile_cmd, timeout=30)
    record["compiled"] = compile_result["ok"]
    if not compile_result["ok"]:
        shutil.copyfile(backup, source_file)
        record["error"] = compile_result["stderr"][-600:]
        record["note"] = "patch reverted: it did not compile"
        return record

    record["restart"] = _restart(ctx)

    # The only accepted proof of a fix: the attack fails now, using a
    # different payload than the one that originally worked.
    set_fresh(True)
    for kind in kinds:
        attempt_id = ctx.next_attempt_id()
        started = time.time()
        try:
            results = ATTACKS[kind](ctx, attempt_id)
        except Exception as exc:  # noqa: BLE001
            record["verification"].append({
                "kind": kind, "attempt_id": attempt_id, "verdict": "ERROR",
                "error": f"{type(exc).__name__}: {exc}",
            })
            continue
        worst = "FAILED"
        checks: list[dict[str, Any]] = []
        for result in results:
            verdict = verify(kind, result, ctx.store)
            checks = verdict["checks"]
            if verdict["verdict"] == "CONFIRMED":
                worst = "CONFIRMED"
        if record["restart"].get("restart_failed"):
            status = "NOT_VERIFIED"
        else:
            status = "PATCH_VERIFIED" if worst == "FAILED" else "PATCH_FAILED"
        ctx.log_attempt({
            "attempt_id": attempt_id, "agent": "blue-verify", "round": round_no,
            "kind": kind, "label": f"re-attack after patch ({kind})",
            "verdict": status, "checks": checks, "evidence": [], "at": started,
        })
        if status == "PATCH_VERIFIED" and ctx.findings.get(kind):
            ctx.findings[kind].verdict = "PATCHED"
        record["verification"].append({
            "kind": kind, "attempt_id": attempt_id, "status": status,
            "still_exploitable": worst == "CONFIRMED",
        })
    set_fresh(False)
    return record
