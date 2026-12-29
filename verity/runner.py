"""Start a target regardless of its stack.

The duel only needs two things from a target: a command that serves it on
loopback, and a port. Everything stack-specific lives here.
"""
from __future__ import annotations

import json
import os
import shutil
from typing import Any

from . import recon, sandbox


def detect_entry(target_dir: str) -> dict[str, Any]:
    files = recon.list_files(target_dir, max_files=400)
    names = {os.path.basename(f["path"]) for f in files}
    stack = recon.detect_stack(target_dir, files)

    php = shutil.which("php") or "php"
    if "artisan" in names:
        return {"stack": "php-laravel", "entry": "artisan",
                "cmd": [php, "artisan", "serve", "--host=127.0.0.1", "--port={port}"],
                "env": {}}
    if os.path.exists(os.path.join(target_dir, "public", "index.php")):
        return {"stack": "php", "entry": "public/index.php",
                "cmd": [php, "-S", "127.0.0.1:{port}", "-t", "public"], "env": {}}

    if "package.json" in names:
        entry = "server.js"
        try:
            with open(os.path.join(target_dir, "package.json"), "r", encoding="utf-8") as handle:
                data = json.load(handle)
            main = data.get("main") or ""
            scripts = (data.get("scripts") or {}).get("start") or ""
            candidate = main or scripts.split()[-1] if (main or scripts) else ""
            if candidate and os.path.exists(os.path.join(target_dir, candidate)):
                entry = candidate
        except (OSError, json.JSONDecodeError):
            pass
        for fallback in ("server.js", "index.js", "app.js", "main.js"):
            if entry == "server.js" and not os.path.exists(os.path.join(target_dir, entry)):
                if fallback in names:
                    entry = fallback
                    break
        return {"stack": "node", "entry": entry,
                "cmd": ["node", entry], "env": {}}

    for entry in ("app.py", "server.py", "main.py"):
        if entry in names:
            env = {}
            vendor = os.path.join(target_dir, "vendor")
            if os.path.isdir(vendor):
                env["PYTHONPATH"] = vendor
            return {"stack": "python", "entry": entry,
                    "cmd": [sandbox.python_exe(target_dir), entry], "env": env}

    if "index.php" in names:
        return {"stack": "php", "entry": "index.php",
                "cmd": [php, "-S", "127.0.0.1:{port}", "-t", "."], "env": {}}

    if "pom.xml" in names or "build.gradle" in names:
        return {"stack": "java", "entry": "", "cmd": [], "env": {},
                "note": "java build not automated; provide a start command"}

    return {"stack": stack.get("languages", ["unknown"])[0] if stack.get("languages") else "unknown",
            "entry": "", "cmd": [], "env": {}, "note": "no known entry point"}


def start(target_dir: str, port: int, log_path: str, extra_args: list[str] | None = None):
    info = detect_entry(target_dir)
    if not info["cmd"]:
        return None, {"ok": False, "error": f"cannot start this target: {info.get('note', '')}"}
    cmd = []
    for part in info["cmd"]:
        cmd.append(part.replace("{port}", str(port)))
    if info["stack"] == "python":
        cmd += ["--port", str(port)]
    elif info["stack"] == "node":
        cmd += ["--port", str(port)]
    cmd += extra_args or []
    handle, start_info = sandbox.start_server(
        cmd, cwd=target_dir, port=port, log_path=log_path, env=info["env"])
    start_info.update({"stack": info["stack"], "entry": info["entry"], "cmd": cmd})
    return handle, start_info
